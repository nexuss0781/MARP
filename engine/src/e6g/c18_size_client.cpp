#include "c18_size_client.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ir_transport.hpp"
#include "../e6/size_boundary.hpp"

extern char** environ;

namespace e6g {
namespace {

using namespace marp::v2;

void close_if_open(int& fd) noexcept {
    if (fd >= 0) {
        static_cast<void>(::close(fd));
        fd = -1;
    }
}

}  // namespace

SizeClient::SizeClient(std::string executable_path) : executable_(std::move(executable_path)) {
    if (executable_.empty()) {
        std::array<char, 4096> buffer{};
        const ssize_t length = ::readlink("/proc/self/exe", buffer.data(), buffer.size() - 1u);
        if (length > 0) {
            std::string self(buffer.data(), static_cast<std::size_t>(length));
            const std::size_t slash = self.rfind('/');
            if (slash != std::string::npos) {
                executable_ = self.substr(0u, slash + 1u) + "c18_size_worker";
            }
        }
    }
    static_cast<void>(start());
}

SizeClient::~SizeClient() { stop(); }

bool SizeClient::start() {
    if (running()) return true;
    if (executable_.empty()) {
        broken_ = true;
        return false;
    }
    int to_child[2] = {-1, -1};
    int from_child[2] = {-1, -1};
    // Every end is close-on-exec, so the worker cannot inherit a copy of its own
    // pipe ends (which would keep the stream open and hide the end of input).
    // `dup2` clears the flag on exactly the two descriptors it installs.
    if (::pipe(to_child) != 0) {
        broken_ = true;
        return false;
    }
    for (const int fd : {to_child[0], to_child[1]}) {
        static_cast<void>(::fcntl(fd, F_SETFD, FD_CLOEXEC));
    }
    if (::pipe(from_child) != 0) {
        close_if_open(to_child[0]);
        close_if_open(to_child[1]);
        broken_ = true;
        return false;
    }

    for (const int fd : {from_child[0], from_child[1]}) {
        static_cast<void>(::fcntl(fd, F_SETFD, FD_CLOEXEC));
    }

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close_if_open(to_child[0]);
        close_if_open(to_child[1]);
        close_if_open(from_child[0]);
        close_if_open(from_child[1]);
        broken_ = true;
        return false;
    }
    static_cast<void>(
        posix_spawn_file_actions_adddup2(&actions, to_child[0], STDIN_FILENO));
    static_cast<void>(
        posix_spawn_file_actions_adddup2(&actions, from_child[1], STDOUT_FILENO));
    std::vector<char> name(executable_.begin(), executable_.end());
    name.push_back('\0');
    char* arguments[] = {name.data(), nullptr};
    pid_t pid = 0;
    const int spawned = posix_spawn(&pid, name.data(), &actions, nullptr, arguments, environ);
    static_cast<void>(posix_spawn_file_actions_destroy(&actions));
    close_if_open(to_child[0]);
    close_if_open(from_child[1]);
    if (spawned != 0) {
        close_if_open(to_child[1]);
        close_if_open(from_child[0]);
        broken_ = true;
        return false;
    }
    to_worker_ = to_child[1];
    from_worker_ = from_child[0];
    pid_ = static_cast<long>(pid);
    return true;
}

void SizeClient::stop() noexcept {
    if (to_worker_ >= 0) {
        static_cast<void>(::close(to_worker_));
        to_worker_ = -1;
    }
    if (from_worker_ >= 0) {
        static_cast<void>(::close(from_worker_));
        from_worker_ = -1;
    }
    if (pid_ > 0) {
        int status = 0;
        pid_t waited = 0;
        do {
            waited = ::waitpid(static_cast<pid_t>(pid_), &status, 0);
        } while (waited == -1 && errno == EINTR);
        pid_ = -1;
    }
}

bool SizeClient::write_all(const char* data, std::size_t size) noexcept {
    std::size_t done = 0u;
    while (done < size) {
        const ssize_t wrote = ::write(to_worker_, data + done, size - done);
        if (wrote <= 0) {
            if (wrote < 0 && errno == EINTR) continue;
            return false;
        }
        done += static_cast<std::size_t>(wrote);
    }
    return true;
}

bool SizeClient::read_all(char* data, std::size_t size) noexcept {
    std::size_t done = 0u;
    while (done < size) {
        const ssize_t got = ::read(from_worker_, data + done, size - done);
        if (got <= 0) {
            if (got < 0 && errno == EINTR) continue;
            return false;
        }
        done += static_cast<std::size_t>(got);
    }
    return true;
}

MeasureResult<BigInt> SizeClient::request(const Ir& ir) {
    ++requests_;
    auto failing = [this](MeasureCode code) {
        ++failures_;
        broken_ = true;
        return MeasureResult<BigInt>(code);
    };
    if (broken_ || !running()) return failing(MeasureCode::Io);

    // The request body is the C16 private transport form of `ir`, built in this
    // process with no E3 header.  `ir_transport` writes it to a `FILE*`, so the
    // bytes are produced into a memory stream and forwarded to the pipe; no
    // file is created, named, or opened.
    char* frame_bytes = nullptr;
    std::size_t frame_size = 0u;
    std::FILE* staging = ::open_memstream(&frame_bytes, &frame_size);
    if (staging == nullptr) return failing(MeasureCode::Io);
    const bool put_ok = put_ir(staging, ir);
    const bool closed = std::fclose(staging) == 0;
    struct FrameGuard {
        char*& bytes;
        ~FrameGuard() { std::free(bytes); }
    } guard{frame_bytes};
    if (!put_ok) return failing(MeasureCode::Limit);
    if (!closed || frame_bytes == nullptr) return failing(MeasureCode::Io);
    if (!write_all(frame_bytes, frame_size)) return failing(MeasureCode::Io);

    char frame[9] = {0};
    if (!read_all(frame, sizeof(frame))) return failing(MeasureCode::Io);
    const auto status = static_cast<unsigned char>(frame[0]);
    if (status != 0u) {
        switch (status) {
            case 7: return failing(MeasureCode::Limit);
            case 4: return failing(MeasureCode::Invalid);
            default: return failing(MeasureCode::Io);
        }
    }
    u64 count = 0u;
    for (unsigned i = 0u; i < 8u; ++i) {
        count |= static_cast<u64>(static_cast<unsigned char>(frame[1u + i])) << (i * 8u);
    }
    if (count > (1ull << 20)) return failing(MeasureCode::Limit);
    std::string bytes(static_cast<std::size_t>(count), '\0');
    if (count != 0u && !read_all(bytes.data(), bytes.size())) {
        return failing(MeasureCode::Io);
    }
    const auto parsed = BigInt::from_le_bytes(bytes);
    if (!parsed.ok()) return failing(MeasureCode::Invalid);
    return parsed.value();
}

}  // namespace e6g

marp::v2::MeasureResult<marp::v2::BigInt> marp::v2::e6_detail::size_only(const Ir& ir) {
    // One worker per process, created on first use.  The worker is the only
    // object in the C18 link graph that reaches E3.
    static e6g::SizeClient client{};
    return client.request(ir);
}
