#include "spill_store.hpp"

#include <cerrno>
#include <cstring>
#include <memory>
#include <new>
#include <utility>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace marp::v2 {
namespace {

// One read-only mapping over the whole spill capacity, created once.  `mmap`
// keeps span addresses stable, which is what lets an `Atom` hold a
// `std::span` into the store and survive later spills.
struct Mapping {
    void* base = MAP_FAILED;
    std::uint64_t length = 0;

    Mapping() = default;
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;

    ~Mapping() {
        if (base != MAP_FAILED && length != 0) {
            static_cast<void>(::munmap(base, static_cast<std::size_t>(length)));
        }
    }
};

// Rounds a requested spill capacity up to a 2 MiB (page) multiple, with a
// 2 MiB floor.  A pure function of its argument.
[[nodiscard]] std::uint64_t round_capacity(std::uint64_t requested) {
    constexpr std::uint64_t kRoom = 1ull << 21;
    if (requested <= kRoom) return kRoom;
    const std::uint64_t rounded = ((requested - 1u) / kRoom + 1u) * kRoom;
    return rounded < kRoom ? kRoom : rounded;
}

}  // namespace

// ---------------------------------------------------------------------------
// PayloadHandle
// ---------------------------------------------------------------------------

// What a handle owns: the resident vector, or the mapping plus this payload's
// placement in it.  A spilled handle holds the mapping itself, so the payload
// outlives the store and the returned `Ir` stays valid.
struct PayloadHandle::Storage {
    std::shared_ptr<const std::vector<std::uint8_t>> resident;
    std::shared_ptr<const Mapping> mapping;
    std::span<const std::uint8_t> bytes{};
    SpillExtent extent{};
    bool spilled = false;
    const SpillStore* owner = nullptr;
};

std::span<const std::uint8_t> PayloadHandle::bytes() const noexcept {
    return storage_ == nullptr ? std::span<const std::uint8_t>{} : storage_->bytes;
}

std::shared_ptr<void> PayloadHandle::share() const noexcept {
    return storage_ == nullptr ? nullptr : std::static_pointer_cast<void>(storage_);
}

bool PayloadHandle::spilled() const noexcept {
    return storage_ != nullptr && storage_->spilled;
}

SpillExtent PayloadHandle::extent() const noexcept {
    return storage_ == nullptr ? SpillExtent{} : storage_->extent;
}

PayloadHandle::HandleRef PayloadHandle::handle_ref() const noexcept {
    if (storage_ == nullptr || !storage_->spilled) return HandleRef{};
    return HandleRef{storage_->owner, storage_->extent};
}

// ---------------------------------------------------------------------------
// SpillStore
// ---------------------------------------------------------------------------

struct SpillStore::Impl {
    int handle = -1;                     // the unnamed, already-unlinked handle
    std::shared_ptr<Mapping> mapping;    // one read-only view over `capacity`
    std::uint64_t capacity = 0;          // declared spill bytes, page multiple
    std::uint64_t written = 0;           // spill bytes written so far
    std::uint64_t resident_used = 0;     // payload bytes held in RAM
    std::uint64_t memory_cap = 0;
    std::uint64_t injected_byte_budget = 0;
    SpillFailure failure = SpillFailure::None;
    SpillStats stats;
    std::vector<SpillExtent> extents;

    // Declared here so its destruction order keeps the mapping alive across the
    // descriptor close (members are destroyed in reverse declaration order).
    ~Impl() {
        if (handle >= 0) {
            static_cast<void>(::close(handle));
            handle = -1;
        }
    }

    // Creates the unnamed handle and its single read-only mapping.  The handle is
    // unlinked immediately, so no directory ever contains a name for it.  Any
    // failure closes the descriptor and reports `Io`; a partial store is never
    // left behind.
    [[nodiscard]] MeasureStatus open_handle() {
        if (handle >= 0) return MeasureStatus{};
        if (failure == SpillFailure::OnOpen) return MeasureCode::Io;
        if (capacity == 0) return MeasureCode::Invalid;

        int fd = -1;
        // A fixed, environment-free list of temporary directories.  The store
        // never reads `TMPDIR`, the working directory, or any other variable.
        for (const char* directory : {"/tmp", "/var/tmp", "/dev/shm"}) {
            std::string pattern = std::string(directory) + "/marp-e6-c18-spill-XXXXXX";
            fd = ::mkstemp(pattern.data());
            if (fd >= 0) {
                static_cast<void>(::unlink(pattern.c_str()));
                break;
            }
        }
        if (fd < 0) return MeasureCode::Io;
        handle = fd;

        if (failure == SpillFailure::OnTruncate) return MeasureCode::Io;
        if (::ftruncate(handle, static_cast<off_t>(capacity)) != 0) {
            static_cast<void>(::close(handle));
            handle = -1;
            return MeasureCode::Io;
        }

        void* view = ::mmap(nullptr, static_cast<std::size_t>(capacity), PROT_READ,
                            MAP_SHARED, handle, 0);
        if (view == MAP_FAILED) {
            static_cast<void>(::close(handle));
            handle = -1;
            return MeasureCode::Io;
        }
        auto mapped = std::make_shared<Mapping>();
        mapped->base = view;
        mapped->length = capacity;
        mapping = std::move(mapped);
        ++stats.spill_maps;
        return MeasureStatus{};
    }

    // Appends `payload` at the current spill offset and returns its placement.
    [[nodiscard]] MeasureResult<SpillExtent> append(std::span<const std::uint8_t> payload) {
        const std::uint64_t length = static_cast<std::uint64_t>(payload.size());
        if (written > capacity || length > capacity - written) {
            // The declared capacity is a resource bound, not an OS limit: a
            // payload that does not fit is `Invalid` before a byte is written.
            return MeasureCode::Invalid;
        }
        if (injected_byte_budget != 0 &&
            (written > injected_byte_budget || length > injected_byte_budget - written)) {
            return MeasureCode::Io;
        }
        const MeasureStatus opened = open_handle();
        if (!opened.ok()) return opened.code();
        if (failure == SpillFailure::OnWrite) return MeasureCode::Io;

        std::size_t done = 0;
        while (done < payload.size()) {
            const ssize_t wrote = ::pwrite(handle, payload.data() + done,
                                           payload.size() - done,
                                           static_cast<off_t>(written + done));
            if (wrote <= 0) {
                if (wrote < 0 && errno == EINTR) continue;
                return MeasureCode::Io;
            }
            done += static_cast<std::size_t>(wrote);
        }
        if (mapping == nullptr) return MeasureCode::Io;
        const SpillExtent extent{written, length};
        extents.push_back(extent);
        written += length;
        ++stats.spilled_payloads;
        stats.spill_bytes += length;
        stats.spilled = true;
        return extent;
    }
};

SpillStore::SpillStore(SpillLimits limits) : limits_(limits) {
    impl_ = std::make_shared<Impl>();
    impl_->failure = limits.failure;
    impl_->injected_byte_budget = limits.injected_byte_budget;
    impl_->memory_cap = limits.memory_cap;
    impl_->capacity = round_capacity(limits.spill_capacity != 0
                                         ? limits.spill_capacity
                                         : default_spill_capacity(limits.memory_cap));
}

SpillStore::~SpillStore() = default;
SpillStore::SpillStore(SpillStore&&) noexcept = default;
SpillStore& SpillStore::operator=(SpillStore&&) noexcept = default;

std::uint64_t SpillStore::default_spill_capacity(std::uint64_t memory_cap) noexcept {
    // A deterministic declaration derived from the configured cap: four times
    // the cap, floored at 8 MiB.  The planner overrides it from the source
    // length, so the capacity a run uses is a function of its input.
    constexpr std::uint64_t kFloor = 8ull << 20;
    const std::uint64_t requested = memory_cap == 0 ? kFloor : memory_cap * 4u;
    return round_capacity(requested < kFloor ? kFloor : requested);
}

MeasureResult<PayloadHandle> SpillStore::store(std::span<const std::uint8_t> payload) {
    auto& self = *impl_;
    ++self.stats.payloads;
    self.stats.atom_bytes += static_cast<std::uint64_t>(payload.size());

    const std::uint64_t length = static_cast<std::uint64_t>(payload.size());

    // Resident while the cap allows it.  The decision is a function of the cap
    // and of the payload sizes in allocation order, never of the clock, the
    // address of the allocation, or the thread that made it.
    const bool fits = self.resident_used <= self.memory_cap &&
                      length <= self.memory_cap - self.resident_used;
    if (!self.stats.spilled && fits) {
        auto storage = std::make_shared<PayloadHandle::Storage>();
        auto bytes = std::make_shared<std::vector<std::uint8_t>>();
        try {
            bytes->assign(payload.begin(), payload.end());
        } catch (const std::bad_alloc&) {
            return MeasureCode::Limit;
        }
        storage->resident = bytes;
        storage->bytes = std::span<const std::uint8_t>(bytes->data(), bytes->size());
        self.resident_used += length;
        self.stats.resident_bytes += length;
        PayloadHandle handle;
        handle.storage_ = std::move(storage);
        return handle;
    }

    const MeasureResult<SpillExtent> extent = self.append(payload);
    if (!extent.ok()) return extent.code();

    auto storage = std::make_shared<PayloadHandle::Storage>();
    const auto* base = static_cast<const std::uint8_t*>(self.mapping->base);
    storage->mapping = self.mapping;
    storage->bytes = std::span<const std::uint8_t>(
        base + static_cast<std::ptrdiff_t>(extent.value().offset),
        static_cast<std::size_t>(extent.value().length));
    storage->extent = extent.value();
    storage->spilled = true;
    storage->owner = this;
    PayloadHandle handle;
    handle.storage_ = std::move(storage);
    return handle;
}

MeasureResult<std::vector<std::uint8_t>> SpillStore::read_back(std::uint64_t offset,
                                                               std::uint64_t length) const {
    auto& self = *impl_;  // counters are instrumentation, not payload state
    if (self.failure == SpillFailure::OnRead) return MeasureCode::Io;
    if (self.handle < 0 || self.mapping == nullptr) return MeasureCode::Io;
    if (offset > self.written || length > self.written - offset) return MeasureCode::Io;
    if (length > static_cast<std::uint64_t>(SIZE_MAX)) return MeasureCode::Limit;

    std::vector<std::uint8_t> out(static_cast<std::size_t>(length));
    if (length == 0) return out;

    // Read back through the descriptor (the read path) and require the mapping
    // to agree, so a `PASS` is a proof about the stored bytes, not a bet on one
    // of two views.
    std::size_t done = 0;
    while (done < out.size()) {
        const ssize_t got = ::pread(self.handle, out.data() + done, out.size() - done,
                                    static_cast<off_t>(offset + done));
        if (got <= 0) {
            if (got < 0 && errno == EINTR) continue;
            return MeasureCode::Io;
        }
        done += static_cast<std::size_t>(got);
    }
    const auto* base = static_cast<const std::uint8_t*>(self.mapping->base);
    const auto* view = base + static_cast<std::ptrdiff_t>(offset);
    if (std::memcmp(out.data(), view, out.size()) != 0) return MeasureCode::Io;
    ++self.stats.spill_reads;
    return out;
}

MeasureResult<std::vector<std::uint8_t>> SpillStore::read_back(
    const PayloadHandle& handle) const {
    if (handle.storage_ == nullptr) return MeasureCode::Invalid;
    if (!handle.storage_->spilled) return MeasureCode::Invalid;
    return read_back(handle.storage_->extent.offset, handle.storage_->extent.length);
}

const std::vector<SpillExtent>& SpillStore::extents() const noexcept { return impl_->extents; }
std::uint64_t SpillStore::capacity() const noexcept { return impl_->capacity; }
const SpillStats& SpillStore::stats() const noexcept { return impl_->stats; }
const SpillLimits& SpillStore::limits() const noexcept { return limits_; }
std::uint64_t SpillStore::spill_bytes() const noexcept { return impl_->stats.spill_bytes; }
bool SpillStore::spilled() const noexcept { return impl_->stats.spilled; }
bool SpillStore::handle_open() const noexcept { return impl_->handle >= 0; }

}  // namespace marp::v2
