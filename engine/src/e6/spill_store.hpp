// MARP v2 — E6 SELECT — C18 PLAN — atom spill store.
//
// §5.5: "Atom payloads spill to a temporary stream when the configured memory
// cap is reached.  Spill files are unnamed temporary handles, deleted on exit."
//
// The store owns every atom payload the planner produces.  It has two modes that
// yield byte-identical payloads:
//
//   * resident — while Σ payload bytes <= the cap, payloads are `std::vector`
//     storage held by the store;
//   * spilled  — once the cap is reached, payloads are appended to one unnamed
//     temporary handle (`mkstemp` immediately followed by `unlink`, so the
//     handle has no directory entry from the moment it exists) and addressed
//     through one read-only `mmap` view of that handle.
//
// Both modes return a `PayloadHandle` whose `share()` is a `std::shared_ptr<void>`
// owning the backing storage.  An `Atom`'s `owner` (E2's frozen additive member)
// holds that handle, so the returned `Ir` keeps its payload bytes alive with no
// change to the frozen E2 surface.
//
// The mapping is created once, at the first spill, covering the whole declared
// spill capacity, so every payload span a spilled run hands out stays valid for
// the life of the handle: a payload span is never invalidated by a later spill.
//
// Failure discipline (E6-I10): any open, write, read, truncate, seek, or map
// failure is `Io`.  The store never returns a partial span and never zero-fills.
//
// Determinism: the store changes only *where* a payload lives, never its bytes,
// so a spilled run and a resident run produce byte-identical `Ir` values.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "mapr/e4/e4_measure.hpp"

namespace marp::v2 {

// Additive C18 instrumentation.  Counters never influence a payload.
struct SpillStats {
    std::uint64_t payloads = 0;          // allocations requested
    std::uint64_t atom_bytes = 0;        // Σ payload byte lengths
    std::uint64_t resident_bytes = 0;    // payload bytes kept in RAM
    std::uint64_t spill_bytes = 0;       // payload bytes written to the handle
    std::uint64_t spill_maps = 0;        // read-only mappings created
    std::uint64_t spill_reads = 0;       // read-back calls served
    std::uint64_t spilled_payloads = 0;  // payloads stored in the handle
    bool spilled = false;                // the handle was created and written
};

// Deterministic failure injection.  `None` is the production path; the gate
// injects the others to prove a spill failure is `Io` and never a partial term.
// The hook is a value on the store, never an environment variable, so no caller
// that does not hold a `SpillLimits` can reach it.
enum class SpillFailure : std::uint8_t {
    None = 0,
    OnOpen = 1,      // the unnamed handle cannot be created
    OnWrite = 2,     // a spill write fails
    OnRead = 3,      // the read-back view cannot be mapped
    OnTruncate = 4,  // a handle size operation fails
    OnExhausted = 5, // the injected byte budget is exhausted (an `Io` write)
};

struct SpillLimits {
    std::uint64_t memory_cap = 64ull << 20;  // resident payload bytes
    SpillFailure failure = SpillFailure::None;
    // Test-only: the store refuses to write more than this many spilled bytes,
    // reporting `Io` exactly where the OS would report a full device.  0 = no
    // injected budget.
    std::uint64_t injected_byte_budget = 0;
    // Bytes the spill mapping may address.  0 selects `default_spill_capacity`.
    // The planner sets it from the source length, so the value is a function of
    // the input and nothing else.
    std::uint64_t spill_capacity = 0;
};

// One payload's placement in the spill handle.
struct SpillExtent {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

class SpillStore;

// A handle to one payload.  `bytes()` is valid for as long as the handle (or any
// copy of it, or the `Ir` that owns it) lives.
class PayloadHandle {
public:
    PayloadHandle() = default;

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept;
    // E2's `Atom::owner` is a `std::shared_ptr<void>`; this is the control block
    // that keeps the resident storage or the mapping alive.
    [[nodiscard]] std::shared_ptr<void> share() const noexcept;
    [[nodiscard]] bool valid() const noexcept { return storage_ != nullptr; }
    [[nodiscard]] bool spilled() const noexcept;
    // The placement of a spilled payload; `length == 0` for a resident one.
    [[nodiscard]] SpillExtent extent() const noexcept;
    // When the payload lives in the spill handle, the store that owns it and the
    // placement, so a caller can read the bytes back through the store's read
    // path.  A resident payload yields `owner == nullptr`.
    struct HandleRef {
        const SpillStore* owner = nullptr;
        SpillExtent extent{};
    };
    [[nodiscard]] HandleRef handle_ref() const noexcept;

private:
    friend class SpillStore;

    struct Storage;

    std::shared_ptr<Storage> storage_{};
};

// The atom store.  One instance owns one unnamed handle for a whole run.
class SpillStore {
public:
    explicit SpillStore(SpillLimits limits = {});
    ~SpillStore();

    SpillStore(const SpillStore&) = delete;
    SpillStore& operator=(const SpillStore&) = delete;
    SpillStore(SpillStore&&) noexcept;
    SpillStore& operator=(SpillStore&&) noexcept;

    // Capacity the mapping will offer when `SpillLimits::spill_capacity == 0`.
    [[nodiscard]] static std::uint64_t default_spill_capacity(std::uint64_t memory_cap) noexcept;

    // Copies `payload` into the store.  `Io` when the cap is exceeded and the
    // handle cannot be opened, written, or mapped; `Invalid` when the payload
    // range would overflow the store's 64-bit offsets or the declared capacity.
    [[nodiscard]] MeasureResult<PayloadHandle> store(std::span<const std::uint8_t> payload);

    // Re-reads `length` bytes at `offset` of the spill region through the
    // store's read path, so a caller can prove read-back against its own digest.
    // `Io` for an unavailable handle, an out-of-range request, or an injected
    // read failure.
    [[nodiscard]] MeasureResult<std::vector<std::uint8_t>> read_back(
        std::uint64_t offset, std::uint64_t length) const;

    // The same read for a payload this store handed out.  `Invalid` for a
    // resident payload (there is no handle extent to re-read).
    [[nodiscard]] MeasureResult<std::vector<std::uint8_t>> read_back(
        const PayloadHandle& handle) const;

    [[nodiscard]] const SpillStats& stats() const noexcept;
    [[nodiscard]] const SpillLimits& limits() const noexcept;
    [[nodiscard]] std::uint64_t spill_bytes() const noexcept;
    // The placement of every payload written to the handle, in allocation order.
    [[nodiscard]] const std::vector<SpillExtent>& extents() const noexcept;
    [[nodiscard]] std::uint64_t capacity() const noexcept;
    [[nodiscard]] bool spilled() const noexcept;
    // True when the unnamed handle exists (a spilled store, even before a
    // failure aborted the run).
    [[nodiscard]] bool handle_open() const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
    SpillLimits limits_;
};

}  // namespace marp::v2
