#include "process_transport.hpp"

#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <new>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <vector>
#include <unistd.h>

#include "ir_transport.hpp"
#include "mapr/e6/e6_select.hpp"
#include "../e6/size_boundary.hpp"

extern char** environ;

namespace e6g {
namespace {

using namespace marp::v2;
struct FileCloser {
    void operator()(std::FILE* file) const noexcept {
        if (file != nullptr) static_cast<void>(std::fclose(file));
    }
};
using PrivateFile = std::unique_ptr<std::FILE, FileCloser>;

[[nodiscard]] MeasureResult<PrivateFile> run_size_worker(const Ir& ir) {
    PrivateFile request(std::tmpfile());
    PrivateFile response(std::tmpfile());
    if (!request || !response) return MeasureCode::Io;
    if (!put_ir(request.get(), ir)) {
        return std::ferror(request.get()) != 0 ? MeasureCode::Io : MeasureCode::Limit;
    }
    if (std::fflush(request.get()) != 0 || std::fseek(request.get(), 0L, SEEK_SET) != 0) {
        return MeasureCode::Io;
    }

    const std::filesystem::path executable =
        std::filesystem::read_symlink("/proc/self/exe").parent_path() / "c16_size_worker";
    const std::string executable_name = executable.string();
    std::vector<char> executable_argument(executable_name.begin(), executable_name.end());
    executable_argument.push_back('\0');
    char* arguments[] = {executable_argument.data(), nullptr};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return MeasureCode::Io;

    pid_t process = 0;
    const int input_action = posix_spawn_file_actions_adddup2(
        &actions, fileno(request.get()), STDIN_FILENO);
    const int output_action = posix_spawn_file_actions_adddup2(
        &actions, fileno(response.get()), STDOUT_FILENO);
    int spawn_result = input_action == 0 && output_action == 0
                           ? posix_spawn(&process, executable_name.c_str(), &actions,
                                         nullptr, arguments, environ)
                           : EIO;
    static_cast<void>(posix_spawn_file_actions_destroy(&actions));
    if (spawn_result != 0) return MeasureCode::Io;

    int status = 0;
    pid_t waited = 0;
    do {
        waited = waitpid(process, &status, 0);
    } while (waited == -1 && errno == EINTR);
    if (waited != process || !WIFEXITED(status)) return MeasureCode::Io;
    switch (WEXITSTATUS(status)) {
        case 0: break;
        case 4: return MeasureCode::Invalid;
        case 7: return MeasureCode::Limit;
        default: return MeasureCode::Io;
    }
    if (std::fseek(response.get(), 0L, SEEK_SET) != 0) return MeasureCode::Io;
    return response;
}

}  // namespace

MeasureResult<BigInt> size_request(const Ir& ir) {
    try {
        auto response = run_size_worker(ir);
        if (!response.ok()) return response.code();
        BigInt size;
        if (!get_bigint(response.value().get(), size) ||
            std::fgetc(response.value().get()) != EOF ||
            std::ferror(response.value().get()) != 0) {
            return MeasureCode::Io;
        }
        return size;
    } catch (const std::bad_alloc&) {
        return MeasureCode::Limit;
    } catch (...) {
        return MeasureCode::Io;
    }
}

}  // namespace e6g

marp::v2::MeasureResult<marp::v2::BigInt> marp::v2::e6_detail::size_only(
    const Ir& ir) {
    return e6g::size_request(ir);
}
