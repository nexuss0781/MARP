// MARP v2 — E6 SELECT — C18 PLAN — persistent E3 size-only worker.
//
// C16's cost model needs E3's exact canonical wire size (§4.3: "E6 MAY call only
// this function from E3").  C16 satisfies that edge with a separate process that
// imports `encoded_size` and never shares an address space with the incompatible
// E4 `Source` declaration (`engine/src/e6g/c16_size_worker.cpp`).
//
// That worker answers exactly one request.  The planner issues tens of thousands
// of size requests per run, so a per-request `posix_spawn` would dominate the
// run; C18 therefore keeps one worker alive for the whole run and speaks the same
// bounded private protocol (`ir_transport.hpp`, not MARP wire) per request:
//
//   request   an IR as `put_ir` writes it
//   response  1 status byte (0 ok | 3 io | 4 invalid | 7 limit)
//             then, on ok, a `put_bigint` length
//
// The isolation property is unchanged: this process is the only place E3 is
// linked, and no C18 object imports an E3 symbol.
#include <cerrno>
#include <cstdio>
#include <new>
#include <unistd.h>

#include "mapr/e3/e3_wire.hpp"

#include "ir_transport.hpp"

namespace {

[[nodiscard]] bool write_all(int fd, const char* data, std::size_t size) {
    std::size_t done = 0u;
    while (done < size) {
        const ssize_t wrote = ::write(fd, data + done, size - done);
        if (wrote <= 0) {
            if (wrote < 0 && errno == EINTR) continue;
            return false;
        }
        done += static_cast<std::size_t>(wrote);
    }
    return true;
}

}  // namespace

int main() {
    using namespace marp::v2;
    try {
        for (;;) {
            auto ir = e6g::get_ir(stdin);
            if (!ir.ok()) {
                // A clean end of stream on a request boundary is the only exit.
                if (std::feof(stdin) != 0 && std::ferror(stdin) == 0) return 0;
                return std::ferror(stdin) != 0 ? 3 : 4;
            }
            // Drain the request buffer so the next `get_ir` starts on a boundary.
            if (std::fflush(stdout) != 0) return 3;

            const auto size = encoded_size(ir.value());
            char status = 0;
            if (!size.ok()) {
                status = size.code() == WireCode::Limit ? 7 : 4;
                if (!write_all(STDOUT_FILENO, &status, 1u)) return 3;
                if (std::fflush(stdout) != 0) return 3;
                continue;
            }
            char frame[9] = {0};
            const std::vector<u8> bytes = size.value().to_le_bytes();
            if (bytes.size() > 8u * 1024u) return 7;
            // Inline framing: status byte, 8-byte length, then the value bytes.
            const u64 count = static_cast<u64>(bytes.size());
            for (u32 i = 0u; i < 8u; ++i) {
                frame[1u + i] = static_cast<char>(static_cast<u8>(count >> (i * 8u)));
            }
            if (!write_all(STDOUT_FILENO, frame, 9u)) return 3;
            if (!bytes.empty() &&
                !write_all(STDOUT_FILENO, reinterpret_cast<const char*>(bytes.data()),
                           bytes.size())) {
                return 3;
            }
        }
    } catch (const std::bad_alloc&) {
        return 7;
    } catch (...) {
        return 3;
    }
}
