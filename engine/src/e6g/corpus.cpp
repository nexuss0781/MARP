#include "corpus.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_term.hpp"

namespace e6g {
using namespace marp::v2;
namespace {
constexpr u64 kib = 1024, mib = kib * kib, gib = kib * mib;

u64 mix(u64 state) {
    auto z = state + 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

void random_bytes(u64 seed, u64 offset, std::span<u8> dst) {
    auto word = mix(seed + (offset / 8) * 0x9e3779b97f4a7c15ull);
    for (auto& b : dst) {
        if (offset % 8 == 0) word = mix(seed + (offset / 8) * 0x9e3779b97f4a7c15ull);
        b = static_cast<u8>(word >> (8 * (offset % 8)));
        ++offset;
    }
}

class VirtualSource final : public Source {
public:
    VirtualSource(unsigned id, u64 length) : id_(id), length_(length) {
        if (id == 3 || id == 15) {
            constexpr std::string_view alphabet = " etaoinshrdlucmfwypvbgkjqxz";
            tile_.resize(64 * kib);
            for (u64 i = 0; i < tile_.size(); ++i) {
                tile_[i] = i % 80 == 79 ? '\n' : static_cast<u8>(alphabet[mix(0x463033 + i) % alphabet.size()]);
            }
        } else if (id == 4 || id == 8 || id == 9) {
            tile_.resize(id == 4 ? 64 * kib : id == 8 ? 4 * kib : 100 * kib);
            random_bytes(0x4d41525000000000ull + id, 0, tile_);
        }
    }

    BigInt size() const noexcept override { return BigInt(length_); }
    MeasureCode read(const BigInt& start, std::span<u8> dst) const noexcept override {
        const auto off = start.to_u64_checked();
        if (!off || *off > length_ || dst.size() > length_ - *off) return MeasureCode::Io;
        if (dst.empty()) return MeasureCode::Ok;
        if (id_ != 15) return generate(id_, *off, dst);
        // 1G zero + 1G text + 256M gradient + 1G counter + 768M noise.
        constexpr std::array<u64, 6> bounds{0, gib, 2*gib, 2*gib+256*mib, 3*gib+256*mib, 4*gib};
        constexpr std::array<unsigned, 5> ids{2, 3, 5, 6, 10};
        auto at = *off;
        for (std::size_t i = 0; i < ids.size() && !dst.empty(); ++i) {
            if (at >= bounds[i+1]) continue;
            const auto n = std::min<u64>(dst.size(), bounds[i+1] - at);
            if (generate(ids[i], at - bounds[i], dst.first(n)) != MeasureCode::Ok) return MeasureCode::Io;
            at += n;
            dst = dst.subspan(n);
        }
        return MeasureCode::Ok;
    }
private:
    MeasureCode generate(unsigned id, u64 offset, std::span<u8> dst) const noexcept {
        switch (id) {
            case 0: case 2: std::fill(dst.begin(), dst.end(), 0); break;
            case 1: std::fill(dst.begin(), dst.end(), 0xa5); break;
            case 3: case 4:
                while (!dst.empty()) {
                    const auto at = offset % tile_.size();
                    const auto n = std::min(dst.size(), tile_.size()-at);
                    std::copy_n(tile_.data()+at, n, dst.data());
                    dst = dst.subspan(n);
                    offset += n;
                }
                break;
            case 5: case 6:
                for (auto& b : dst) {
                    b = static_cast<u8>(id == 5 ? 19 + 13 * offset : offset);
                    ++offset;
                }
                break;
            case 7: {
                constexpr u64 conn = 0xd800000000000000ull, init = 0x4d41525048314637ull;
                const auto initial = lfsr_state_at_byte_offset(conn, init, BigInt(offset));
                if (!initial.ok()) return MeasureCode::Io;
                auto state = initial.value();
                for (auto& b : dst) b = lfsr_next_byte(state, conn);
                break;
            }
            case 8:
                for (auto& b : dst) {
                    b = tile_[offset % (4*kib)];
                    if (offset % mib == mix(offset / mib) % mib) b ^= 0x81;
                    ++offset;
                }
                break;
            case 9:
                for (auto& b : dst) {
                    const auto block = offset / (100*kib), position = offset % (100*kib);
                    b = tile_[position];
                    // Exactly 1024 modifications in each complete 100 KiB copy.
                    if (block < 10 && (position + 13*block) % 100 == 0) b ^= static_cast<u8>(1+block);
                    ++offset;
                }
                break;
            case 10: random_bytes(0xf10f10f10f10f10full, offset, dst); break;
            default: return MeasureCode::Io;
        }
        return MeasureCode::Ok;
    }
    unsigned id_;
    u64 length_;
    std::vector<u8> tile_;
};

class FileSource final : public Source {
public:
    explicit FileSource(const std::filesystem::path& path) : fd_(open(path.c_str(), O_RDONLY | O_CLOEXEC)) {
        struct stat st{};
        if (fd_ >= 0 && (fstat(fd_, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0)) {
            close(fd_);
            fd_ = -1;
        }
        if (fd_ >= 0) length_ = static_cast<u64>(st.st_size);
    }
    FileSource(const FileSource&) = delete;
    FileSource& operator=(const FileSource&) = delete;
    ~FileSource() override { if (fd_ >= 0) close(fd_); }
    bool valid() const noexcept { return fd_ >= 0; }
    BigInt size() const noexcept override { return BigInt(length_); }
    MeasureCode read(const BigInt& offset, std::span<u8> dst) const noexcept override {
        const auto start = offset.to_u64_checked();
        if (!start || *start > length_ || dst.size() > length_ - *start) return MeasureCode::Io;
        u64 at = *start;
        while (!dst.empty()) {
            const auto got = pread(fd_, dst.data(), dst.size(), static_cast<off_t>(at));
            if (got < 0 && errno == EINTR) continue;
            if (got <= 0) return MeasureCode::Io;
            at += static_cast<u64>(got);
            dst = dst.subspan(static_cast<std::size_t>(got));
        }
        return MeasureCode::Ok;
    }
private:
    int fd_;
    u64 length_ = 0;
};
}  // namespace

std::vector<Fixture> corpus(const std::filesystem::path& root, const std::filesystem::path& real,
                            const std::filesystem::path& coded) {
    const std::array<u64, 11> sizes{0, 1, gib, gib, 4*gib, 256*mib, gib, gib, gib, mib, gib};
    constexpr std::array notes{"empty", "A5", "zeros", "64 KiB printable text tile", "64 KiB SplitMix64 tile",
        "affine start 19 step 13", "affine start 0 step 1", "pinned F07 LFSR", "4 KiB / 1 MiB nested; 1 XOR edit per MiB",
        "ten 100 KiB copies with 1% mutation and a 24 KiB unmutated tail", "SplitMix64 LE seed f10f10f10f10f10f"};
    std::vector<Fixture> result;
    for (unsigned i = 0; i < sizes.size(); ++i) {
        result.push_back({(i < 10 ? "F0" : "F") + std::to_string(i), notes[i], std::make_unique<VirtualSource>(i, sizes[i])});
    }
    const auto register_file = [&](std::string id, const auto& supplied, const char* path) {
        auto file = std::make_unique<FileSource>(supplied.empty() ? root / path : supplied);
        const auto label = supplied.empty() ? std::string(path) : supplied.string();
        if (label.find_first_of("\t\n\r") != std::string::npos) throw std::invalid_argument("invalid fixture display path");
        const auto present = file->valid();
        result.push_back({std::move(id), label, present ? std::move(file) : nullptr});
    };
    register_file("F11", real, default_real);
    register_file("F12", coded, default_coded);
    result.push_back({"F15", "zeros 1 GiB + text 1 GiB + gradient 256 MiB + counter 1 GiB + noise 768 MiB",
                      std::make_unique<VirtualSource>(15, 4*gib)});
    return result;
}

std::string source_sha256(const Source& source) {
    mapr::Sha256 sha;
    const auto n = source.size().to_u64_checked().value();
    std::vector<u8> block(mib);
    for (u64 offset = 0; offset < n;) {
        const auto count = std::min<u64>(block.size(), n - offset);
        if (source.read(BigInt(offset), {block.data(), count}) != MeasureCode::Ok
            || sha.update({reinterpret_cast<const char*>(block.data()), count}) != mapr::ErrCode::Ok) {
            throw std::runtime_error("fixture hash read failed");
        }
        offset += count;
    }
    std::string out;
    constexpr std::string_view digits = "0123456789abcdef";
    const auto digest = sha.finish();
    for (const auto b : digest.value()) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}
}  // namespace e6g
