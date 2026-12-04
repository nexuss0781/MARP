#include "process_transport.hpp"

#include <cerrno>
#include <filesystem>
#include <memory>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ir_transport.hpp"
#include "../e6/size_boundary.hpp"

extern char** environ;

namespace e6g {
using namespace marp::v2;
namespace {
struct Close { void operator()(std::FILE* f) const { std::fclose(f); } };
using File = std::unique_ptr<std::FILE, Close>;

MeasureResult<File> launch(const Ir& ir, bool check, std::span<const u8> expected) {
    // tmpfile provides an unnamed private handle on Linux. The E6 library does
    // not open a file, start a process or link either wire ABI directly.
    File in(std::tmpfile()), out(std::tmpfile());
    if (!in || !out) return MeasureCode::Io;
    if (!put_ir(in.get(), ir)) return std::ferror(in.get()) ? MeasureCode::Io : MeasureCode::Limit;
    if (check && (!put_u64(in.get(), expected.size()) || (!expected.empty()
        && std::fwrite(expected.data(), 1, expected.size(), in.get()) != expected.size()))) return MeasureCode::Io;
    if (std::fflush(in.get()) != 0 || std::fseek(in.get(), 0, SEEK_SET) != 0) return MeasureCode::Io;
    auto executable = (std::filesystem::read_symlink("/proc/self/exe").parent_path() / "e6g_wire").string();
    char size_mode[] = "--size", check_mode[] = "--check";
    char* argv[] = {executable.data(), check ? check_mode : size_mode, nullptr};
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return MeasureCode::Io;
    pid_t pid{};
    const bool spawned = posix_spawn_file_actions_adddup2(&actions, fileno(in.get()), STDIN_FILENO) == 0
        && posix_spawn_file_actions_adddup2(&actions, fileno(out.get()), STDOUT_FILENO) == 0
        && posix_spawn(&pid, executable.c_str(), &actions, nullptr, argv, environ) == 0;
    posix_spawn_file_actions_destroy(&actions);
    if (!spawned) return MeasureCode::Io;
    int status = 0;
    pid_t done;
    do { done = waitpid(pid, &status, 0); } while (done == -1 && errno == EINTR);
    if (done != pid || !WIFEXITED(status)) return MeasureCode::Io;
    switch (WEXITSTATUS(status)) {
        case 0: break;
        case 4: return MeasureCode::Invalid;
        case 6: return MeasureCode::Mismatch;
        case 7: return MeasureCode::Limit;
        default: return MeasureCode::Io;
    }
    if (std::fseek(out.get(), 0, SEEK_SET) != 0) return MeasureCode::Io;
    return out;
}
}  // namespace

MeasureResult<CheckedWire> check_wire(const Ir& ir, std::span<const u8> expected) {
    auto response = launch(ir, true, expected);
    if (!response.ok()) return response.code();
    auto* f = response.value().get();
    u64 n = 0;
    CheckedWire wire;
    if (!get_u64(f, n) || n > 2 * transport_cap || !get_u64(f, wire.covered)
        || !get_u64(f, wire.stored_atoms) || wire.covered > expected.size()) return MeasureCode::Io;
    wire.bytes.resize(n);
    if (std::fread(wire.bytes.data(), 1, n, f) != n || std::fgetc(f) != EOF || std::ferror(f)) return MeasureCode::Io;
    return wire;
}

MeasureResult<BigInt> size_request(const Ir& ir) {
    auto response = launch(ir, false, {});
    if (!response.ok()) return response.code();
    u64 count = 0;
    auto* f = response.value().get();
    if (!get_u64(f, count) || std::fgetc(f) != EOF || std::ferror(f)) return MeasureCode::Io;
    return BigInt(count);
}
}  // namespace e6g

marp::v2::MeasureResult<marp::v2::BigInt> marp::v2::e6_detail::size_only(const Ir& ir) {
    return e6g::size_request(ir);
}
