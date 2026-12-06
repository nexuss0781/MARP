#include "e6g_cases.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_term.hpp"

namespace e6g {
namespace {

using marp::v2::BigInt;
using marp::v2::MeasureCode;
using marp::v2::MeasureResult;
using marp::v2::Source;
using marp::v2::u8;
using marp::v2::u64;

constexpr u64 kKiB = 1024u;
constexpr u64 kMiB = 1024u * kKiB;
constexpr u64 kGiB = 1024u * kMiB;
constexpr u64 kF09MemberBytes = 100u * kKiB;
constexpr u64 kF09Members = 10u;
constexpr u64 kF09Bytes = kF09MemberBytes * kF09Members;
constexpr u64 kF08BaseBytes = 4u * kKiB;
constexpr u64 kF08UnitBytes = kMiB;
constexpr u64 kF08Units = kGiB / kF08UnitBytes;
constexpr u64 kF10Seed = 0x4d415250463130ULL;
constexpr u64 kF09Seed = 0x4d415250463039ULL;
constexpr u64 kF08Seed = 0xE5B2u;
constexpr u64 kF07Connection = 0xD800000000000000ULL;
constexpr u64 kF07Initial = 0x4D41525048314637ULL;
constexpr u64 kSplitmixGamma = 0x9E3779B97F4A7C15ULL;
constexpr u64 kSplitmixMul1 = 0xBF58476D1CE4E5B9ULL;
constexpr u64 kSplitmixMul2 = 0x94D049BB133111EBULL;
constexpr std::string_view kText =
    "MARP v2 H1 FIXTURES: a byte string is opaque; no file-type classes. ";

struct GeneratorCache {
    std::vector<u8> text;
    std::vector<u8> tile;
    std::vector<u8> gram_base;
    std::vector<u8> f09;

    explicit GeneratorCache(std::string_view id) {
        if (id == "F03" || id == "F15") text = make_text_block();
        if (id == "F04" || id == "F15") tile = make_tile();
        if (id == "F08") gram_base = splitmix_bytes(kF08Seed,
                                                     static_cast<std::size_t>(kF08BaseBytes));
        if (id == "F09") f09 = make_f09();
    }

    [[nodiscard]] static std::vector<u8> make_text_block() {
        std::vector<u8> block(static_cast<std::size_t>(64u * kKiB));
        for (std::size_t i = 0u; i < block.size(); ++i) {
            block[i] = static_cast<u64>(i) % 64u == 63u
                           ? static_cast<u8>('\n')
                           : static_cast<u8>(kText[i % kText.size()]);
        }
        return block;
    }

    [[nodiscard]] static std::vector<u8> make_tile() {
        std::vector<u8> block(static_cast<std::size_t>(64u * kKiB));
        for (std::size_t i = 0u; i < block.size(); ++i) {
            const u64 index = static_cast<u64>(i);
            const u64 value = (index * 13u) ^ (index >> 8u) ^ 0x5Au;
            block[i] = static_cast<u8>(value & 0xFFu);
        }
        return block;
    }

    [[nodiscard]] static u64 splitmix_word(u64 seed, u64 word_index) noexcept {
        u64 value = seed + kSplitmixGamma * (word_index + 1u);
        value = (value ^ (value >> 30u)) * kSplitmixMul1;
        value = (value ^ (value >> 27u)) * kSplitmixMul2;
        return value ^ (value >> 31u);
    }

    [[nodiscard]] static std::vector<u8> splitmix_bytes(u64 seed, std::size_t count) {
        std::vector<u8> output(count);
        std::size_t position = 0u;
        u64 word_index = 0u;
        while (position < output.size()) {
            const u64 word = splitmix_word(seed, word_index++);
            for (unsigned byte_index = 0u; byte_index < 8u && position < output.size();
                 ++byte_index) {
                output[position++] = static_cast<u8>((word >> (8u * byte_index)) & 0xFFu);
            }
        }
        return output;
    }

    [[nodiscard]] static std::vector<u8> make_f09() {
        const std::vector<u8> base = splitmix_bytes(
            kF09Seed, static_cast<std::size_t>(kF09MemberBytes));
        std::vector<u8> output;
        output.reserve(static_cast<std::size_t>(kF09Bytes));
        for (u64 member = 0u; member < kF09Members; ++member) {
            std::vector<u8> current = base;
            for (u64 mutation = 0u; mutation < 1024u; ++mutation) {
                const u64 position = (mutation * 101u + member * 97u) % kF09MemberBytes;
                const u8 delta = static_cast<u8>(1u + ((mutation + member) % 255u));
                current[static_cast<std::size_t>(position)] = static_cast<u8>(
                    (static_cast<u64>(current[static_cast<std::size_t>(position)]) + delta) & 0xFFu);
            }
            output.insert(output.end(), current.begin(), current.end());
        }
        return output;
    }
};

[[nodiscard]] u64 fixture_size(std::string_view id) noexcept {
    if (id == "F00") return 0u;
    if (id == "F01") return 1u;
    if (id == "F02" || id == "F03" || id == "F06" || id == "F07" || id == "F08" || id == "F10") {
        return kGiB;
    }
    if (id == "F04" || id == "F15") return 4u * kGiB;
    if (id == "F05") return 256u * kMiB;
    if (id == "F09") return kF09Bytes;
    return 0u;
}

[[nodiscard]] bool known_generated_id(std::string_view id) noexcept {
    return id == "F00" || id == "F01" || id == "F02" || id == "F03" ||
           id == "F04" || id == "F05" || id == "F06" || id == "F07" ||
           id == "F08" || id == "F09" || id == "F10" || id == "F15";
}

[[nodiscard]] std::filesystem::path resolved_path(
    const std::filesystem::path& root, const std::filesystem::path& supplied,
    std::string_view default_relative) {
    const std::filesystem::path path = supplied.empty()
                                           ? std::filesystem::path(default_relative)
                                           : supplied;
    return path.is_absolute() ? path : root / path;
}

[[nodiscard]] std::string path_note(const std::filesystem::path& root,
                                    const std::filesystem::path& path) {
    std::error_code error;
    const auto relative = std::filesystem::relative(path, root, error);
    return error ? path.generic_string() : relative.generic_string();
}

[[nodiscard]] u8 f08_byte(const GeneratorCache& cache, u64 position) noexcept {
    const u64 unit = position / kF08UnitBytes;
    const u64 in_unit = position % kF08UnitBytes;
    u8 value = cache.gram_base[static_cast<std::size_t>(in_unit % kF08BaseBytes)];
    const u64 mutation = (4097u * (unit + 1u)) % kF08UnitBytes;
    if (in_unit == mutation) value = static_cast<u8>(value ^ 0x5Au);
    return value;
}

[[nodiscard]] bool fill_repeat(const std::vector<u8>& block, u64 position,
                               std::span<u8> output) noexcept {
    if (block.empty()) return false;
    std::size_t done = 0u;
    while (done < output.size()) {
        const std::size_t in_block = static_cast<std::size_t>(
            (position + static_cast<u64>(done)) % static_cast<u64>(block.size()));
        const std::size_t count = std::min(output.size() - done, block.size() - in_block);
        std::copy_n(block.begin() + static_cast<std::ptrdiff_t>(in_block), count,
                    output.begin() + static_cast<std::ptrdiff_t>(done));
        done += count;
    }
    return true;
}

[[nodiscard]] MeasureCode fill_generated(std::string_view id, u64 position,
                                         std::span<u8> output,
                                         const GeneratorCache& cache) noexcept {
    if (id == "F15") {
        constexpr std::array<std::string_view, 5> parts{
            "F02", "F03", "F05", "F06", "F10"};
        constexpr std::array<u64, 5> lengths{
            kGiB, kGiB, 256u * kMiB, kGiB, 768u * kMiB};
        std::size_t done = 0u;
        u64 offset = position;
        std::size_t part = 0u;
        while (part < parts.size() && offset >= lengths[part]) {
            offset -= lengths[part];
            ++part;
        }
        while (done < output.size() && part < parts.size()) {
            const u64 available = lengths[part] - offset;
            const std::size_t count = static_cast<std::size_t>(std::min<u64>(
                static_cast<u64>(output.size() - done), available));
            const MeasureCode code = fill_generated(
                parts[part], offset, output.subspan(done, count), cache);
            if (code != MeasureCode::Ok) return code;
            done += count;
            offset = 0u;
            ++part;
        }
        return done == output.size() ? MeasureCode::Ok : MeasureCode::Invalid;
    }

    if (id == "F00") return output.empty() ? MeasureCode::Ok : MeasureCode::Invalid;
    if (id == "F01") {
        if (position != 0u || output.size() != 1u) return MeasureCode::Invalid;
        output[0] = 0xA5u;
        return MeasureCode::Ok;
    }
    if (id == "F02") {
        std::fill(output.begin(), output.end(), 0u);
        return MeasureCode::Ok;
    }
    if (id == "F03") return fill_repeat(cache.text, position, output)
                                      ? MeasureCode::Ok : MeasureCode::Invalid;
    if (id == "F04") return fill_repeat(cache.tile, position, output)
                                      ? MeasureCode::Ok : MeasureCode::Invalid;
    if (id == "F05" || id == "F06") {
        const u64 step = id == "F05" ? 3u : 1u;
        const u64 bias = id == "F05" ? 11u : 0u;
        for (std::size_t index = 0u; index < output.size(); ++index) {
            const u64 value = (((position + static_cast<u64>(index)) & 0xFFu) * step + bias) & 0xFFu;
            output[index] = static_cast<u8>(value);
        }
        return MeasureCode::Ok;
    }
    if (id == "F07") {
        const auto result = marp::v2::lfsr_read_range(
            kF07Connection, kF07Initial, BigInt(position), output);
        return result.ok() ? MeasureCode::Ok : MeasureCode::Invalid;
    }
    if (id == "F08") {
        for (std::size_t index = 0u; index < output.size(); ++index) {
            output[index] = f08_byte(cache, position + static_cast<u64>(index));
        }
        return MeasureCode::Ok;
    }
    if (id == "F09") {
        if (position > kF09Bytes || static_cast<u64>(output.size()) > kF09Bytes - position ||
            cache.f09.size() != static_cast<std::size_t>(kF09Bytes)) {
            return MeasureCode::Invalid;
        }
        std::copy_n(cache.f09.begin() + static_cast<std::ptrdiff_t>(position), output.size(),
                    output.begin());
        return MeasureCode::Ok;
    }
    if (id == "F10") {
        std::size_t done = 0u;
        while (done < output.size()) {
            const u64 absolute = position + static_cast<u64>(done);
            const u64 word = GeneratorCache::splitmix_word(kF10Seed, absolute / 8u);
            const unsigned first_byte = static_cast<unsigned>(absolute % 8u);
            const std::size_t count = std::min<std::size_t>(8u - first_byte,
                                                            output.size() - done);
            for (std::size_t index = 0u; index < count; ++index) {
                const unsigned shift = 8u * (first_byte + static_cast<unsigned>(index));
                output[done + index] = static_cast<u8>((word >> shift) & 0xFFu);
            }
            done += count;
        }
        return MeasureCode::Ok;
    }
    return MeasureCode::Invalid;
}

class GeneratedSource final : public Source {
public:
    explicit GeneratedSource(std::string id)
        : id_(std::move(id)), size_(fixture_size(id_)), cache_(id_) {}

    [[nodiscard]] BigInt size() const noexcept override { return BigInt(size_); }

    [[nodiscard]] MeasureCode read(const BigInt& offset,
                                   std::span<u8> destination) const noexcept override {
        const auto start = offset.to_u64_checked();
        if (!start.has_value() || *start > size_ ||
            static_cast<u64>(destination.size()) > size_ - *start) {
            return MeasureCode::Io;
        }
        return fill_generated(id_, *start, destination, cache_);
    }

private:
    std::string id_;
    u64 size_ = 0u;
    GeneratorCache cache_;
};

class FileSource final : public Source {
public:
    explicit FileSource(const std::filesystem::path& path) : path_(path) {
        fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) throw std::runtime_error("cannot open supplied fixture bytes");
        struct stat info {};
        if (::fstat(fd_, &info) != 0 || info.st_size < 0) {
            static_cast<void>(::close(fd_));
            fd_ = -1;
            throw std::runtime_error("cannot stat supplied fixture bytes");
        }
        size_ = static_cast<u64>(info.st_size);
    }

    ~FileSource() override {
        if (fd_ >= 0) static_cast<void>(::close(fd_));
    }

    [[nodiscard]] BigInt size() const noexcept override { return BigInt(size_); }

    [[nodiscard]] MeasureCode read(const BigInt& offset,
                                   std::span<u8> destination) const noexcept override {
        const auto start = offset.to_u64_checked();
        if (!start.has_value() || *start > size_ ||
            static_cast<u64>(destination.size()) > size_ - *start) {
            return MeasureCode::Io;
        }
        std::size_t done = 0u;
        while (done < destination.size()) {
            const u64 current = *start + static_cast<u64>(done);
            const ssize_t count = ::pread(fd_, destination.data() + done,
                                          destination.size() - done,
                                          static_cast<off_t>(current));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return MeasureCode::Io;
            done += static_cast<std::size_t>(count);
        }
        return MeasureCode::Ok;
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_;
    int fd_ = -1;
    u64 size_ = 0u;
};

[[nodiscard]] std::string construction(std::string_view id) {
    if (id == "F00") return "kind=empty";
    if (id == "F01") return "kind=literal;value=0xa5";
    if (id == "F02") return "kind=zero;bytes=1073741824";
    if (id == "F03") return "kind=text-repeat;block=65536;count=16384;line=64;text=H1-pinned-v1";
    if (id == "F04") return "kind=tile-repeat;tile=65536;count=65536;stride=13;salt=0x5a";
    if (id == "F05") return "kind=affine;step=3;bias=11;mod=256";
    if (id == "F06") return "kind=affine;step=1;bias=0;mod=256";
    if (id == "F07") return "kind=lfsr;bits=64;conn=0xd800000000000000;init=0x4d41525048314637;pack=msb";
    if (id == "F08") return "kind=nested-grammar;base=4096;unit=1048576;units=1024;seed=0xe5b2;mutation_at=4097*(unit_index+1)%1048576;mutation_xor=0x5a";
    if (id == "F09") return "kind=near-corpus;members=10;member_bytes=102400;seed=0x4d415250463039;mutation_bps=100;mutations=1024;stride=101;member_stride=97";
    if (id == "F10") return "kind=splitmix64;seed=0x4d415250463130;byte_order=little-endian;bytes_per_draw=8";
    if (id == "F15") return "kind=concat;segments=F02:1073741824,F03:1073741824,F05:268435456,F06:1073741824,F10:805306368";
    return "";
}

[[nodiscard]] std::string hex_digest(const std::array<std::uint8_t, 32>& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(64u);
    for (const std::uint8_t byte : digest) {
        output.push_back(digits[byte >> 4u]);
        output.push_back(digits[byte & 0x0Fu]);
    }
    return output;
}

}  // namespace

const std::vector<std::string>& fixture_ids() {
    static const std::vector<std::string> ids{
        "F00", "F01", "F02", "F03", "F04", "F05", "F06",
        "F07", "F08", "F09", "F10", "F11", "F12", "F15"};
    return ids;
}

std::unique_ptr<Source> open_source(std::string_view id,
                                    const FixtureOptions& options) {
    if (known_generated_id(id)) return std::make_unique<GeneratedSource>(std::string(id));
    const std::filesystem::path root = std::filesystem::absolute(options.root);
    if (id == "F11") {
        const auto path = resolved_path(root, options.real_path,
                                        "specs_and_reports/v2/W-V1/test_1mb.mapr");
        return std::make_unique<FileSource>(path);
    }
    if (id == "F12") {
        const auto path = resolved_path(root, options.coded_path,
                                        "specs_and_reports/v2/corpus/E6/real/F12.zlib");
        return std::make_unique<FileSource>(path);
    }
    throw std::invalid_argument("unknown fixture id");
}

MeasureResult<FixtureInfo> identify_fixture(std::string_view id,
                                            const FixtureOptions& options) {
    FixtureInfo info;
    info.id = std::string(id);
    info.construction = construction(id);
    if (id == "F11" || id == "F12") {
        const std::filesystem::path root = std::filesystem::absolute(options.root);
        const std::filesystem::path path = id == "F11"
            ? resolved_path(root, options.real_path,
                           "specs_and_reports/v2/W-V1/test_1mb.mapr")
            : resolved_path(root, options.coded_path,
                           "specs_and_reports/v2/corpus/E6/real/F12.zlib");
        const bool external = id == "F11" ? options.real_is_external
                                           : options.coded_is_external;
        const std::string_view canonical_path = id == "F11"
            ? "specs_and_reports/v2/W-V1/test_1mb.mapr"
            : "specs_and_reports/v2/corpus/E6/real/F12.zlib";
        info.path = external ? path_note(root, path) : std::string(canonical_path);
        if (id == "F11") {
            info.construction = external
                ? "source=opaque-supplied-bytes;option=--real"
                : "source=opaque-committed-bytes;registration=F11";
        } else {
            info.construction = external
                ? "source=opaque-supplied-bytes;option=--coded"
                : "source=committed-deterministic-gzip;generator=/usr/bin/gzip -9 -n -c;input=F10[0,1048576);input_sha256=9ca7e5aa2005f560bca25c554b64836091ae778c60ef81c3ec8b3706e98fe7b2;output_sha256_pinned=7c02efe4b433ed0cbae50dc485c5b8afe69f78cf35738cf57451eb01885ab30c";
        }
    } else {
        info.path = "-";
    }
    if (info.construction.empty()) return MeasureCode::Invalid;

    std::unique_ptr<Source> source;
    try {
        source = open_source(id, options);
    } catch (...) {
        return MeasureCode::Io;
    }
    const auto length = source->size().to_u64_checked();
    if (!length.has_value()) return MeasureCode::Limit;
    info.bytes = *length;

    mapr::Sha256 digest;
    std::array<u8, 64u * 1024u> buffer{};
    u64 offset = 0u;
    while (offset < info.bytes) {
        const std::size_t count = static_cast<std::size_t>(std::min<u64>(
            static_cast<u64>(buffer.size()), info.bytes - offset));
        const auto read = source->read(BigInt(offset),
                                       std::span<u8>(buffer.data(), count));
        if (read != MeasureCode::Ok) return MeasureCode::Io;
        const auto update = digest.update(std::string_view(
            reinterpret_cast<const char*>(buffer.data()), count));
        if (update != mapr::ErrCode::Ok) return MeasureCode::Limit;
        offset += static_cast<u64>(count);
    }
    const auto result = digest.finish();
    if (!result.ok()) return MeasureCode::Limit;
    info.sha256 = hex_digest(result.value());

    if (id == "F11" && options.real_path.empty() &&
        (info.bytes != 1'038'503u ||
         info.sha256 != "1b721544e2e0a51e8aca6febccf1644082d47dc6cb368e353d365fb18e62108d")) {
        return MeasureCode::Mismatch;
    }
    if (id == "F12" && options.coded_path.empty() &&
        (info.bytes != 1'048'754u ||
         info.sha256 != "7c02efe4b433ed0cbae50dc485c5b8afe69f78cf35738cf57451eb01885ab30c")) {
        return MeasureCode::Mismatch;
    }
    return info;
}

std::string sha256_hex(std::string_view bytes) {
    const auto result = mapr::Sha256::hash(bytes);
    if (!result.ok()) return {};
    return hex_digest(result.value());
}

}  // namespace e6g
