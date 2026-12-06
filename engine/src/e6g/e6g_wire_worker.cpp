// Integrated E6-G wire harness worker. This process is deliberately separate
// from E4's incompatible `marp::v2::Source` declaration. It is gate code, not an
// E6 component: the only E3 wire operations live here.
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <new>
#include <span>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "ir_transport.hpp"
#include "mapr/e3/e3_wire.hpp"

namespace {

using namespace marp::v2;

class FileSink final : public Sink {
public:
    explicit FileSink(const std::filesystem::path& path) {
        fd_ = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    }

    ~FileSink() override { static_cast<void>(close_ok()); }

    [[nodiscard]] bool opened() const noexcept { return fd_ >= 0; }
    [[nodiscard]] bool io_failed() const noexcept { return io_failed_; }

    [[nodiscard]] bool close_ok() noexcept {
        if (fd_ < 0) return !io_failed_;
        const int descriptor = std::exchange(fd_, -1);
        if (::close(descriptor) != 0) io_failed_ = true;
        return !io_failed_;
    }

    Status write(std::span<const u8> bytes) override {
        if (fd_ < 0) {
            io_failed_ = true;
            return Code::Invalid;
        }
        std::size_t done = 0u;
        while (done < bytes.size()) {
            const ssize_t count = ::write(fd_, bytes.data() + done, bytes.size() - done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) {
                io_failed_ = true;
                return Code::Invalid;
            }
            done += static_cast<std::size_t>(count);
        }
        return Status{};
    }

private:
    int fd_ = -1;
    bool io_failed_ = false;
};

class FileSource final : public Source {
public:
    explicit FileSource(const std::filesystem::path& path) {
        fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) return;
        struct stat info {};
        if (::fstat(fd_, &info) != 0 || info.st_size < 0) {
            static_cast<void>(::close(fd_));
            fd_ = -1;
            return;
        }
        size_ = static_cast<u64>(info.st_size);
        valid_ = true;
    }

    ~FileSource() override {
        if (fd_ >= 0) static_cast<void>(::close(fd_));
    }

    [[nodiscard]] bool valid() const noexcept { return valid_; }
    [[nodiscard]] bool io_failed() const noexcept { return io_failed_; }
    [[nodiscard]] u64 size() const noexcept override { return size_; }

    bool read(u64 offset, std::span<u8> destination) const override {
        if (!valid_ || offset > size_ ||
            static_cast<u64>(destination.size()) > size_ - offset) {
            return false;
        }
        std::size_t done = 0u;
        while (done < destination.size()) {
            const u64 current = offset + static_cast<u64>(done);
            const ssize_t count = ::pread(fd_, destination.data() + done,
                                          destination.size() - done,
                                          static_cast<off_t>(current));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) {
                io_failed_ = true;
                return false;
            }
            done += static_cast<std::size_t>(count);
        }
        return true;
    }

private:
    int fd_ = -1;
    u64 size_ = 0u;
    bool valid_ = false;
    mutable bool io_failed_ = false;
};

[[nodiscard]] int encode(const std::filesystem::path& input_path,
                         const std::filesystem::path& wire_path) {
    std::FILE* input = std::fopen(input_path.c_str(), "rb");
    if (input == nullptr) return 3;
    auto ir = e6g::get_ir(input);
    const bool exact_end = ir.ok() && std::fgetc(input) == EOF && std::feof(input) != 0;
    const bool read_error = std::ferror(input) != 0;
    const bool closed_input = std::fclose(input) == 0;
    if (read_error || !closed_input) return 3;
    if (!ir.ok()) return ir.code() == Code::Limit ? 7 : 4;
    if (!exact_end) return 4;

    FileSink sink(wire_path);
    if (!sink.opened()) return 3;
    const WireStatus result = encode_to(ir.value(), sink);
    const bool closed_output = sink.close_ok();
    if (sink.io_failed() || !closed_output) return 3;
    if (!result.ok()) return result.code() == WireCode::Limit ? 7 : 4;
    return 0;
}

[[nodiscard]] int decode(const std::filesystem::path& wire_path,
                         const std::filesystem::path& output_path) {
    FileSource source(wire_path);
    if (!source.valid()) return 3;
    FileSink sink(output_path);
    if (!sink.opened()) return 3;
    WireLimits limits;
    limits.max_eval_bytes = limits.max_stream_bytes;
    const WireStatus result = decode_stream(source, sink, limits);
    const bool closed_output = sink.close_ok();
    if (source.io_failed() || sink.io_failed() || !closed_output) return 3;
    if (!result.ok()) {
        if (result.code() == WireCode::Limit) return 7;
        return result.code() == WireCode::Mismatch ? 6 : 4;
    }
    return 0;
}

[[nodiscard]] int decode_ir(const std::filesystem::path& wire_path,
                            const std::filesystem::path& output_path) {
    FileSource source(wire_path);
    if (!source.valid()) return 3;
    constexpr u64 kCoverageDecodeArenaBytes = 64u * 1024u * 1024u;
    HeapArena arena(kCoverageDecodeArenaBytes);
    WireLimits limits;
    limits.max_eval_bytes = limits.max_stream_bytes;
    limits.arena_capacity_bytes = kCoverageDecodeArenaBytes;
    const WireResult<Ir> result = marp::v2::decode(source, arena, limits);
    if (source.io_failed()) return 3;
    if (!result.ok()) {
        if (result.code() == WireCode::Limit) return 7;
        return result.code() == WireCode::Mismatch ? 6 : 4;
    }
    std::FILE* output = std::fopen(output_path.c_str(), "wb");
    if (output == nullptr) return 3;
    const bool serialized = e6g::put_ir(output, result.value());
    const bool write_error = std::ferror(output) != 0;
    const bool closed = std::fclose(output) == 0;
    if (write_error || !closed) return 3;
    if (!serialized) return 7;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 4 && std::string_view(argv[1]) == "encode") {
            return encode(argv[2], argv[3]);
        }
        if (argc == 4 && std::string_view(argv[1]) == "decode") {
            return decode(argv[2], argv[3]);
        }
        if (argc == 4 && std::string_view(argv[1]) == "decode-ir") {
            return decode_ir(argv[2], argv[3]);
        }
        return 2;
    } catch (const std::bad_alloc&) {
        return 7;
    } catch (...) {
        return 4;
    }
}
