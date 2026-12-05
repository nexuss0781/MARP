#pragma once

#include <cstdint>
#include <string>

#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"

namespace e6g {

// The C18 side of the persistent size-only transport.  It holds one worker
// process (see `c18_size_worker.cpp`) for its whole lifetime and speaks the
// bounded private protocol of `ir_transport.hpp` per request.  It has no E3
// header and no E3 symbol: the size is computed in the worker process only.
//
// A transport that cannot start its worker fails closed: every `request` is
// `Io`, so a plan can never silently proceed without an exact size.
class SizeClient {
public:
    // `executable_path` is the worker binary; an empty path resolves
    // `<dir of /proc/self/exe>/c18_size_worker`.
    explicit SizeClient(std::string executable_path = {});
    ~SizeClient();

    SizeClient(const SizeClient&) = delete;
    SizeClient& operator=(const SizeClient&) = delete;

    [[nodiscard]] marp::v2::MeasureResult<marp::v2::BigInt> request(
        const marp::v2::Ir& ir);

    [[nodiscard]] bool running() const noexcept { return pid_ > 0 && to_worker_ >= 0; }
    [[nodiscard]] std::uint64_t requests() const noexcept { return requests_; }
    [[nodiscard]] std::uint64_t failures() const noexcept { return failures_; }

private:
    void stop() noexcept;
    [[nodiscard]] bool start();
    [[nodiscard]] bool write_all(const char* data, std::size_t size) noexcept;
    [[nodiscard]] bool read_all(char* data, std::size_t size) noexcept;

    std::string executable_;
    int to_worker_ = -1;
    int from_worker_ = -1;
    long pid_ = -1;
    std::uint64_t requests_ = 0u;
    std::uint64_t failures_ = 0u;
    bool broken_ = false;
};

}  // namespace e6g
