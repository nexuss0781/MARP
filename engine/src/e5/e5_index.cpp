// MARP v2 — E5 STRUCTURE — C15 INDEX (implementation).
//
// A deterministic reference index keyed by `(length, SHA-256)`.  Every entry is
// an earlier range plus the self-contained fragment already verified on it;
// every candidate C15 proposes is re-verified against its own range with C12's
// shared `verify_candidate` predicate (E5 §4.2/§5.5) before it is returned.
//
// Design notes (readings recorded in REPORT/E5/C15-INDEX-REPORT.md §5):
//
//   S1  Entries live in one canonical vector ordered by
//       `(where.begin, length, sha256, canonical_key)` (R7).  Lookup uses an
//       `unordered_map` from the key to the bucket of entry indices, but every
//       iteration that can influence a result walks the canonical vector, never
//       map order (E5-I5).
//   S2  Copies handed out (`snapshot()`, a `RefIndex` copy) share the entry set
//       through `shared_ptr`; a mutation detaches first, so a copy never
//       observes a later insertion (R6).  `clear` re-initialises instead of
//       detaching, so a cleared index observes nothing at all.
//   S3  `insert` cannot re-read the source (§5.4 gives it no `Source`), so it
//       computes the entry's payload digest from the fragment's own denotation
//       in one streaming pass — the fragment's own bytes, no extra copy — and
//       enforces WF, canonicality, and `ℓ(fragment) = |where|` (R1).  Because
//       the fragment is stored by value, every near-search base is a term that
//       expands to the bytes the index re-reads; a dishonest entry can only
//       produce a candidate that the re-verification then rejects.
//   S4  `exact` byte-compares each candidate in bucket order and returns the
//       first byte-equal entry (§5.4).  It never accepts on digest equality
//       (E5-I12) and never merges a digest collision (§9).
//   S5  `near` reads the earlier payload from the source, forms the aligned XOR
//       residual, and builds `Xor(base_fragment, Atom(residual))`.  The residual
//       is never assumed sparse (R4); the result is judged only by §4.2.

#include "mapr/e5/e5_index.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e5/e5_grammar.hpp"

namespace marp::v2 {
namespace {

using Bytes = std::vector<u8>;
using Digest = std::array<u8, 32>;

constexpr u32 kNone = 0xFFFF'FFFFu;

// A payload read bound for the checks that need the bytes in memory.  It is a
// resource bound, not a property of the index key: an entry or a query above it
// is refused with `Limit` rather than silently approximated.
constexpr u64 kMaxIndexPayload = 256ull << 20;

[[nodiscard]] bool less_bytes(const Digest& a, const Digest& b) noexcept {
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

[[nodiscard]] Digest digest_of(std::span<const u8> bytes) {
    const auto got = mapr::Sha256::hash(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!got.ok()) return Digest{};
    return got.value();
}

// Streaming SHA-256 sink: the fragment's denotation is hashed as it is
// emitted, so no payload copy is made.
class DigestSink final : public Sink {
public:
    Status write(std::span<const u8> bytes) override {
        if (bytes.empty()) return Status{};
        if (ctx_.update(std::string_view(reinterpret_cast<const char*>(bytes.data()),
                                         bytes.size())) != mapr::ErrCode::Ok) {
            failed_ = true;
            return Code::Invalid;
        }
        size_ += static_cast<u64>(bytes.size());
        return Status{};
    }

    [[nodiscard]] bool finish(Digest& out) {
        const auto digest = ctx_.finish();
        if (!digest.ok()) return false;
        out = digest.value();
        return true;
    }

    [[nodiscard]] u64 size() const noexcept { return size_; }
    [[nodiscard]] bool failed() const noexcept { return failed_; }

private:
    mapr::Sha256 ctx_;
    u64 size_ = 0;
    bool failed_ = false;
};

// E5 §4.4 total order, spelled once.
[[nodiscard]] bool candidate_less(const Candidate& a, const Candidate& b) {
    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
    if (a.where.end != b.where.end) return a.where.end < b.where.end;
    if (a.origin != b.origin) {
        return static_cast<u8>(a.origin) < static_cast<u8>(b.origin);
    }
    if (a.family != b.family) return a.family < b.family;
    const std::string ka = canonical_key(a.fragment, a.fragment.root);
    const std::string kb = canonical_key(b.fragment, b.fragment.root);
    if (ka != kb) return ka < kb;
    return less_bytes(a.witness.sha256, b.witness.sha256);
}

[[nodiscard]] bool candidate_same_key(const Candidate& a, const Candidate& b) {
    return a.where.begin == b.where.begin && a.where.end == b.where.end &&
           a.origin == b.origin && a.family == b.family &&
           canonical_key(a.fragment, a.fragment.root) ==
               canonical_key(b.fragment, b.fragment.root) &&
           a.witness.sha256 == b.witness.sha256;
}

// Reads `[begin, begin + length)` into `out`; Ok/Io/Limit only (E5 §9).
[[nodiscard]] E5Result<void> read_span(Source& src, u64 begin, u64 length, Bytes& out) {
    if (length > kMaxIndexPayload) return MeasureCode::Limit;
    out.assign(static_cast<std::size_t>(length), 0u);
    if (length == 0u) return E5Result<void>{};
    const MeasureCode rc =
        src.read(BigInt(begin), std::span<u8>(out.data(), out.size()));
    if (rc != MeasureCode::Ok) return MeasureCode::Io;
    return E5Result<void>{};
}

// A constructed candidate re-checked by the full E5 §4.2 predicate: the
// fragment's own records, its length, the containment, and C12's shared
// verifier, which re-reads the source range and compares `eval_stream` to it
// byte for byte.
[[nodiscard]] bool verify_reference_candidate(Source& src, const Candidate& c) {
    if (c.where.begin.compare(BigInt::zero()) < 0) return false;
    if (c.where.end.compare(c.where.begin) < 0) return false;
    if (c.where.end.compare(src.size()) > 0) return false;
    if (!check_well_formed(c.fragment).ok()) return false;
    if (!check_canonical(c.fragment).ok()) return false;
    const auto length = c.where.end.sub(c.where.begin);
    if (!length.ok()) return false;
    if (c.fragment.total_length != length.value()) return false;
    for (const Atom& atom : c.fragment.atoms) {
        const Digest got = digest_of(atom.payload);
        for (std::size_t i = 0; i < got.size(); ++i) {
            if (got[i] != atom.sha256[i]) return false;
        }
    }
    const auto verdict = verify_candidate(src, c);
    if (!verdict.ok() || !verdict.value()) return false;
    return true;
}

// ---------------------------------------------------------------------------
// Entry storage
// ---------------------------------------------------------------------------

struct Entry {
    RefEntry entry;
    Digest key{};
    u64 length = 0;
    std::string fragment_key;  // canonical_key of the fragment root (precomputed)

    // The entry's canonical record at insertion, so a near-search base is a
    // *freshly canonicalised* copy of the stored fragment, not a hand-appended
    // node (S6).  The C04 canonical shape of a constructible term always ends
    // with an identical canonicalisation (`canon(ir)` is idempotent at its own
    // fixed point), so this is `entry.fragment` in practice; the round-trip also
    // gives every near-search base a fresh, self-owned `Ir`.
    Ir canonical;
};

// The stored order (R7): begin, length, digest, fragment key.  It is a function
// of the inserted set only, so permuted insertion yields an identical index.
[[nodiscard]] bool entry_less(const Entry& a, const Entry& b) {
    if (a.entry.where.begin != b.entry.where.begin) {
        return a.entry.where.begin < b.entry.where.begin;
    }
    if (a.length != b.length) return a.length < b.length;
    if (a.key != b.key) return less_bytes(a.key, b.key);
    return a.fragment_key < b.fragment_key;
}

using EntryList = std::vector<Entry>;
using Buckets = std::unordered_map<std::string, std::vector<std::size_t>>;

[[nodiscard]] std::string bucket_key(u64 length, const Digest& digest) {
    std::string key;
    key.reserve(8u + digest.size());
    for (u32 i = 0; i < 8u; ++i) {
        key.push_back(static_cast<char>((length >> (8u * i)) & 0xFFu));
    }
    for (const u8 byte : digest) key.push_back(static_cast<char>(byte));
    return key;
}

[[nodiscard]] std::vector<const Entry*> ordered_entries(const EntryList& entries) {
    std::vector<const Entry*> out;
    out.reserve(entries.size());
    for (const Entry& entry : entries) out.push_back(&entry);
    std::sort(out.begin(), out.end(),
              [](const Entry* a, const Entry* b) { return entry_less(*a, *b); });
    return out;
}

// Attaches a payload as an atom record whose storage this `Ir` owns (the C04
// `Atom::owner` convention) — no copy of the base fragment's payloads is made.
void push_atom(Ir& ir, std::span<const u8> payload) {
    auto owner = std::make_shared<Bytes>(payload.begin(), payload.end());
    Atom atom;
    atom.klass = 0u;
    atom.flags = 0u;
    atom.length = BigInt(static_cast<u64>(owner->size()));
    atom.sha256 = digest_of(std::span<const u8>(owner->data(), owner->size()));
    atom.payload = std::span<const u8>(owner->data(), owner->size());
    atom.owner = owner;
    ir.atoms.push_back(std::move(atom));
}

// Appends `bytes` to `ir` as an atom, or as a `Concat` of atoms when the payload
// exceeds the E2 `kAtomMax` record bound (§4.7).  Returns the new root, or
// `kNone`.
[[nodiscard]] u32 append_bytes(Ir& ir, std::span<const u8> bytes) {
    if (bytes.empty()) {
        Node empty;
        empty.kind = Kind::Empty;
        empty.length = BigInt::zero();
        ir.nodes.push_back(std::move(empty));
        return static_cast<u32>(ir.nodes.size() - 1);
    }
    std::vector<u32> children;
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const std::size_t take =
            std::min<std::size_t>(bytes.size() - offset, static_cast<std::size_t>(kAtomMax));
        push_atom(ir, bytes.subspan(offset, take));
        Node atom_node;
        atom_node.kind = Kind::Atom;
        atom_node.a = BigInt(static_cast<u64>(ir.atoms.size() - 1u));
        atom_node.length = BigInt(static_cast<u64>(take));
        ir.nodes.push_back(std::move(atom_node));
        children.push_back(static_cast<u32>(ir.nodes.size() - 1u));
        offset += take;
    }
    if (children.size() == 1u) return children.front();
    BigInt total = BigInt::zero();
    for (const u32 child : children) total = total.add(ir.nodes[child].length).value();
    Node concat;
    concat.kind = Kind::Concat;
    concat.args = std::move(children);
    concat.length = std::move(total);
    ir.nodes.push_back(std::move(concat));
    return static_cast<u32>(ir.nodes.size() - 1);
}

// The `IndexExact` candidate for `window`: the entry's fragment re-used
// unchanged, `where` set to the query range, and accepted only after §4.2
// re-verifies it there (§5.4, E5-I12).
[[nodiscard]] E5Result<std::optional<Candidate>> exact_candidate_for(
    Source& src, const Entry& entry, const Segment& where, u64 length,
    const Digest& window_digest) {
    Candidate candidate;
    candidate.where = where;
    candidate.fragment = entry.entry.fragment;
    candidate.origin = Origin::IndexExact;
    candidate.family = 0u;
    candidate.witness.a_begin = entry.entry.where.begin;
    candidate.witness.b_begin = where.begin;
    candidate.witness.len = BigInt(length);
    candidate.witness.morph = 0u;
    candidate.witness.param = 0u;
    // §5.4: "the payload digest".  The entry was byte-compared to the window,
    // so the entry's key and the window's digest are the same value except in
    // the constructed collision case, where the stored key is the one the index
    // filed the entry under.
    candidate.witness.sha256 = entry.key;
    (void)window_digest;
    candidate.verified = false;
    candidate.est_bits = 0u;
    if (!verify_reference_candidate(src, candidate)) {
        return std::optional<Candidate>{};
    }
    candidate.verified = true;
    return std::optional<Candidate>{std::move(candidate)};
}

// The `IndexNear` candidate: `Xor(base_fragment, Atom(residual))` (R4).  The
// base fragment is spliced in with its own ids unchanged (it is canonical and
// therefore topologically dense); only the residual and the `Xor` are new.
[[nodiscard]] E5Result<std::optional<Candidate>> near_candidate_for(
    Source& src, const Entry& entry, const Segment& where,
    std::span<const u8> window, Bytes& base_bytes, Bytes& residual,
    NearScanStats& stats) {
    const u64 length = static_cast<u64>(window.size());
    const auto begin = entry.entry.where.begin.to_u64_checked();
    if (!begin.has_value()) return MeasureCode::Limit;

    const E5Result<void> read = read_span(src, *begin, length, base_bytes);
    if (!read.ok()) return read.code();
    stats.bytes_read += length;

    residual.assign(static_cast<std::size_t>(length), 0u);
    bool any = false;
    for (std::size_t i = 0; i < residual.size(); ++i) {
        residual[i] = static_cast<u8>(base_bytes[i] ^ window[i]);
        any = any || residual[i] != 0u;
    }
    if (!any) {
        // An all-zero residual canonicalises to the base itself; an exact
        // duplicate is the exact path's candidate, never a near one.
        ++stats.zero_residual;
        return std::optional<Candidate>{};
    }

    Ir fragment = entry.canonical;  // shallow: payload owners are shared
    const u32 base_root = fragment.root;
    const u32 residual_root = append_bytes(fragment, std::span<const u8>(residual));
    if (residual_root == kNone) {
        ++stats.dropped;
        return std::optional<Candidate>{};
    }
    Node xor_node;
    xor_node.kind = Kind::Xor;
    xor_node.args = {base_root, residual_root};
    xor_node.length = BigInt(length);
    fragment.nodes.push_back(std::move(xor_node));
    fragment.root = static_cast<u32>(fragment.nodes.size() - 1u);
    fragment.total_length = BigInt(length);

    auto canonical = canon(fragment);
    if (!canonical.ok()) {
        ++stats.dropped;
        return std::optional<Candidate>{};
    }

    // §4.1: "digest of the witness inputs" — the two byte streams this candidate
    // references, in witness order A (the base payload) then B (the query
    // window).  This is C13's rule (R7) applied to the index's witness, and it
    // keeps two bases with different payloads distinct even when their
    // residuals happen to be equal.
    Digest digest;
    {
        mapr::Sha256 ctx;
        const auto feed = [&ctx](std::span<const u8> bytes) {
            if (bytes.empty()) return true;
            return ctx.update(std::string_view(
                       reinterpret_cast<const char*>(bytes.data()), bytes.size())) ==
                   mapr::ErrCode::Ok;
        };
        if (!feed(std::span<const u8>(base_bytes)) || !feed(window)) {
            ++stats.dropped;
            return std::optional<Candidate>{};
        }
        const auto finished = ctx.finish();
        if (!finished.ok()) {
            ++stats.dropped;
            return std::optional<Candidate>{};
        }
        digest = finished.value();
    }

    Candidate candidate;
    candidate.where = where;
    candidate.fragment = std::move(canonical).value();
    candidate.origin = Origin::IndexNear;
    candidate.family = 0u;
    candidate.witness.a_begin = entry.entry.where.begin;
    candidate.witness.b_begin = where.begin;
    candidate.witness.len = BigInt(length);
    candidate.witness.morph = 0u;
    candidate.witness.param = 0u;
    candidate.witness.sha256 = digest;
    candidate.verified = false;
    candidate.est_bits = 0u;
    if (!verify_reference_candidate(src, candidate)) {
        ++stats.dropped;
        return std::optional<Candidate>{};
    }
    candidate.verified = true;
    return std::optional<Candidate>{std::move(candidate)};
}

// The canonical record of an entry's fragment (S6): one `canon` round-trip,
// done once at insertion so a near search pays nothing per base.
[[nodiscard]] bool re_canonicalise(const Ir& fragment, Ir& out) {
    auto canonical = canon(fragment);
    if (!canonical.ok()) return false;
    out = std::move(canonical).value();
    return true;
}

// Shared validation and storage.  `key_digest` is the digest the entry is filed
// under; `check_denotation` additionally requires it to equal the digest of the
// entry's own denotation (the `insert` contract, R1).
[[nodiscard]] E5Result<void> insert_impl(EntryList& entries, Buckets& buckets,
                                         RefIndexStats& stats, const Budget& budget,
                                         u64 memory_cap, const RefEntry& entry,
                                         const Digest& key_digest,
                                         bool check_denotation) {
    const Segment& where = entry.where;
    if (where.begin.compare(BigInt::zero()) < 0) return MeasureCode::Invalid;
    if (where.end.compare(where.begin) <= 0) return MeasureCode::Invalid;
    const auto length_big = where.end.sub(where.begin);
    if (!length_big.ok()) return MeasureCode::Invalid;
    const auto length = length_big.value().to_u64_checked();
    if (!length.has_value()) return MeasureCode::Limit;
    if (*length > kMaxIndexPayload) return MeasureCode::Limit;
    if (!check_well_formed(entry.fragment).ok()) return MeasureCode::Invalid;
    if (!check_canonical(entry.fragment).ok()) return MeasureCode::Invalid;
    if (entry.fragment.total_length != length_big.value()) return MeasureCode::Invalid;

    Digest digest = key_digest;
    if (check_denotation) {
        DigestSink sink;
        if (!eval_stream(entry.fragment, sink).ok()) return MeasureCode::Invalid;
        if (sink.failed() || sink.size() != *length) return MeasureCode::Invalid;
        if (!sink.finish(digest)) return MeasureCode::Invalid;
    }

    // Caps before any allocation beyond the entry itself (R5).
    if (static_cast<u64>(entries.size()) >= budget.index_candidates) {
        ++stats.refused;
        return MeasureCode::Limit;
    }
    const u64 stored = stats.stored_bytes;
    if (*length > memory_cap || stored > memory_cap - *length) {
        ++stats.refused;
        return MeasureCode::Limit;
    }

    const std::string key = bucket_key(*length, digest);
    auto it = buckets.find(key);
    if (it != buckets.end()) {
        for (const std::size_t index : it->second) {
            const Entry& existing = entries[index];
            if (existing.entry.where.begin == where.begin &&
                existing.entry.where.end == where.end && existing.key == digest) {
                ++stats.merged;
                return E5Result<void>{};
            }
        }
    }

    Entry stored_entry;
    stored_entry.entry = entry;
    stored_entry.key = digest;
    stored_entry.length = *length;
    stored_entry.fragment_key =
        canonical_key(entry.fragment, entry.fragment.root);
    if (!re_canonicalise(entry.fragment, stored_entry.canonical)) {
        return MeasureCode::Invalid;
    }
    const std::size_t index = entries.size();
    entries.push_back(std::move(stored_entry));
    buckets[key].push_back(index);
    ++stats.insertions;
    stats.stored_bytes = stored + *length;
    stats.entries = static_cast<u64>(entries.size());
    return E5Result<void>{};
}

}  // namespace

// ---------------------------------------------------------------------------
// Impl
// ---------------------------------------------------------------------------

struct RefIndex::Impl {
    Budget budget;
    std::shared_ptr<EntryList> entries = std::make_shared<EntryList>();
    std::shared_ptr<Buckets> buckets = std::make_shared<Buckets>();
    RefIndexStats stats;
    u64 memory_cap = kDefaultIndexMemoryCap;
};

// ---------------------------------------------------------------------------
// RefIndex — lifecycle
// ---------------------------------------------------------------------------

RefIndex::RefIndex() : impl_(std::make_shared<Impl>()) {}

RefIndex::RefIndex(const Budget& budget, u64 memory_cap)
    : impl_(std::make_shared<Impl>()) {
    impl_->budget = budget;
    impl_->memory_cap = memory_cap;
}

RefIndex::~RefIndex() = default;

// Copy / move keep the shared-`Impl` "control block" model (S2): the copy and
// the original address the same entries, and the *first* mutation through
// either detaches only that handle's shared vectors, so the other handle never
// observes a later insertion.  `snapshot()` therefore returns a copy whose
// total-order view is frozen.
RefIndex::RefIndex(const RefIndex&) noexcept = default;
RefIndex& RefIndex::operator=(const RefIndex&) noexcept = default;

RefIndex::RefIndex(RefIndex&&) noexcept = default;
RefIndex& RefIndex::operator=(RefIndex&&) noexcept = default;

void RefIndex::detach() {
    // Control-block detachment (S2): make this handle's `Impl` private before a
    // mutation, so other handles that share the block keep their own view.
    if (impl_.use_count() > 1) {
        impl_ = std::make_shared<Impl>(*impl_);
    }
    if (impl_->entries.use_count() > 1) {
        impl_->entries = std::make_shared<EntryList>(*impl_->entries);
    }
    if (impl_->buckets.use_count() > 1) {
        impl_->buckets = std::make_shared<Buckets>(*impl_->buckets);
    }
}

void RefIndex::clear() {
    // Re-initialise rather than detach: this index forgets everything, and an
    // outstanding snapshot keeps exactly what it saw (S2).
    detach();
    impl_->entries = std::make_shared<EntryList>();
    impl_->buckets = std::make_shared<Buckets>();
    impl_->stats = RefIndexStats{};
}

const RefIndexStats& RefIndex::stats() const noexcept { return impl_->stats; }

u64 RefIndex::entry_count() const noexcept {
    return static_cast<u64>(impl_->entries->size());
}

const Budget& RefIndex::budget() const noexcept { return impl_->budget; }

u64 RefIndex::memory_cap() const noexcept { return impl_->memory_cap; }

// ---------------------------------------------------------------------------
// RefIndex — insertion (E5 §5.4)
// ---------------------------------------------------------------------------

E5Result<void> RefIndex::insert(const Candidate& candidate) {
    if (!candidate.verified) return MeasureCode::Invalid;
    RefEntry entry;
    entry.where = candidate.where;
    entry.fragment = candidate.fragment;
    // Detach before mutation so an outstanding snapshot keeps its view (S2).
    detach();
    return insert_impl(*impl_->entries, *impl_->buckets, impl_->stats, impl_->budget,
                       impl_->memory_cap, entry, Digest{}, true);
}

E5Result<void> RefIndex::insert_with_key(const RefEntry& entry,
                                         std::span<const u8, 32> key_digest) {
    Digest digest{};
    for (std::size_t i = 0; i < digest.size(); ++i) digest[i] = key_digest[i];
    detach();
    return insert_impl(*impl_->entries, *impl_->buckets, impl_->stats, impl_->budget,
                       impl_->memory_cap, entry, digest, false);
}

// ---------------------------------------------------------------------------
// RefIndex — exact search (E5 §5.4)
// ---------------------------------------------------------------------------

namespace {

// The shared exact scan: byte-compares the bucket in stored order and returns
// the first byte-equal entry (§5.4, E5-I12).  `ExactScanStats` records the work.
[[nodiscard]] E5Result<std::optional<const Entry*>> exact_entry(
    Source& src, const EntryList& entries, const Buckets& buckets, const Segment& where,
    std::span<const u8> window, ExactScanStats& out) {
    out = ExactScanStats{};
    const u64 length = static_cast<u64>(window.size());
    const Digest digest = digest_of(window);
    const auto it = buckets.find(bucket_key(length, digest));
    if (it == buckets.end()) return std::optional<const Entry*>{};
    out.bucket_entries = static_cast<u64>(it->second.size());

    std::vector<std::size_t> bucket = it->second;
    // Stored order, so the first byte-equal entry is the earliest one (§5.4).
    std::sort(bucket.begin(), bucket.end(), [&entries](std::size_t a, std::size_t b) {
        return entry_less(entries[a], entries[b]);
    });

    Bytes stored;
    for (const std::size_t index : bucket) {
        const Entry& entry = entries[index];
        if (entry.entry.where.begin == where.begin &&
            entry.entry.where.end == where.end) {
            ++out.skipped_self;  // R2: a reference to the same range is not cross-segment
            continue;
        }
        const auto begin = entry.entry.where.begin.to_u64_checked();
        if (!begin.has_value()) continue;
        const E5Result<void> read = read_span(src, *begin, length, stored);
        if (!read.ok()) return read.code();
        ++out.byte_compared;
        bool equal = true;
        for (std::size_t i = 0; i < stored.size(); ++i) {
            if (stored[i] != window[i]) {
                equal = false;
                break;
            }
        }
        if (!equal) continue;
        out.found = true;
        return std::optional<const Entry*>{&entry};
    }
    return std::optional<const Entry*>{};
}

}  // namespace

E5Result<std::optional<RefEntry>> RefIndex::exact_checked(
    Source& src, Segment where, std::span<const u8> window,
    ExactScanStats* stats) const {
    ExactScanStats local;
    ExactScanStats& out = stats != nullptr ? *stats : local;
    auto got =
        exact_entry(src, *impl_->entries, *impl_->buckets, where, window, out);
    if (!got.ok()) return got.code();
    if (!got.value().has_value()) return std::optional<RefEntry>{};
    return std::optional<RefEntry>{(*got.value())->entry};
}

std::optional<RefEntry> RefIndex::exact(Source& src, Segment where,
                                        std::span<const u8> window) const {
    auto got = exact_checked(src, where, window);
    if (!got.ok()) return std::nullopt;
    return std::move(got).value();
}

E5Result<std::optional<Candidate>> RefIndex::exact_candidate(
    Source& src, const Segment& where, std::span<const u8> window,
    ExactScanStats* stats) const {
    ExactScanStats local;
    ExactScanStats& out = stats != nullptr ? *stats : local;
    auto got =
        exact_entry(src, *impl_->entries, *impl_->buckets, where, window, out);
    if (!got.ok()) return got.code();
    if (!got.value().has_value()) return std::optional<Candidate>{};
    return exact_candidate_for(src, *got.value().value(), where,
                               static_cast<u64>(window.size()), digest_of(window));
}

// ---------------------------------------------------------------------------
// RefIndex — near search (E5 §5.4)
// ---------------------------------------------------------------------------

namespace {

struct NearScan {
    Bytes base_bytes;
    Bytes residual;
};

// One pass over the stored entries in canonical order.  `memory_cap` bounds the
// earlier payload bytes read; exceeding it is `Limit` (§9).  Only verified
// candidates ever reach `results` (§5.5).
[[nodiscard]] E5Result<std::vector<Candidate>> near_scan(Source& src,
                                                         const EntryList& entries,
                                                         const Segment& where,
                                                         std::span<const u8> window,
                                                         u32 max_candidates,
                                                         const Budget& budget,
                                                         u64 memory_cap,
                                                         NearScanStats& out) {
    out = NearScanStats{};
    const u64 length = static_cast<u64>(window.size());
    const u64 limit =
        std::min<u64>(static_cast<u64>(max_candidates), budget.index_candidates);
    out.entry_cap = limit;

    NearScan scan;
    std::vector<Candidate> results;
    for (const Entry* entry : ordered_entries(entries)) {
        ++out.entries_considered;
        if (entry->entry.where.begin == where.begin &&
            entry->entry.where.end == where.end) {
            ++out.skipped_self;  // R2
            continue;
        }
        if (entry->length != length) {
            ++out.skipped_length;
            continue;
        }
        if (static_cast<u64>(results.size()) >= limit) break;
        if (out.bytes_read > memory_cap || length > memory_cap - out.bytes_read) {
            // §9: the memory cap is `Limit` for near search; the exact search
            // continues independently.
            out.memory_capped = true;
            return MeasureCode::Limit;
        }
        ++out.bases;
        auto candidate = near_candidate_for(src, *entry, where, window,
                                            scan.base_bytes, scan.residual, out);
        if (!candidate.ok()) return candidate.code();
        if (!candidate.value().has_value()) continue;
        ++out.candidates_verified;
        results.push_back(std::move(candidate.value()).value());
    }
    std::sort(results.begin(), results.end(), candidate_less);
    results.erase(std::unique(results.begin(), results.end(), candidate_same_key),
                  results.end());
    out.candidates = static_cast<u64>(results.size());
    return results;
}

}  // namespace

E5Result<std::vector<RefEntry>> RefIndex::near_checked(
    Source& src, Segment where, std::span<const u8> window, u32 max_candidates,
    u64 memory_cap, NearScanStats* stats) const {
    NearScanStats local;
    NearScanStats& out = stats != nullptr ? *stats : local;
    auto got = near_scan(src, *impl_->entries, where, window, max_candidates,
                         impl_->budget, memory_cap, out);
    if (!got.ok()) return got.code();
    std::vector<RefEntry> out_entries;
    out_entries.reserve(got.value().size());
    for (const Candidate& c : got.value()) {
        out_entries.push_back(RefEntry{c.where, c.fragment});
    }
    return out_entries;
}

std::vector<RefEntry> RefIndex::near(Source& src, Segment where,
                                     std::span<const u8> window,
                                     u32 max_candidates) const {
    auto got = near_checked(src, where, window, max_candidates, impl_->memory_cap,
                            nullptr);
    if (!got.ok()) return {};
    return std::move(got).value();
}

E5Result<std::vector<Candidate>> RefIndex::near_candidates(
    Source& src, const Segment& where, std::span<const u8> window,
    u32 max_candidates, NearScanStats* stats) const {
    NearScanStats local;
    NearScanStats& out = stats != nullptr ? *stats : local;
    return near_scan(src, *impl_->entries, where, window, max_candidates,
                     impl_->budget, impl_->memory_cap, out);
}

// ---------------------------------------------------------------------------
// RefIndex — merged proposal (E5 §4.4 ordering, E5-I4)
// ---------------------------------------------------------------------------

E5Result<std::vector<Candidate>> RefIndex::propose(
    Source& src, const Segment& where, std::span<const u8> window,
    u32 max_candidates, NearScanStats* stats) const {
    NearScanStats local;
    NearScanStats& out = stats != nullptr ? *stats : local;
    out = NearScanStats{};

    std::vector<Candidate> merged;
    const auto exact = exact_candidate(src, where, window);
    if (!exact.ok()) return exact.code();
    if (exact.value().has_value()) merged.push_back(*exact.value());

    auto near = near_scan(src, *impl_->entries, where, window, max_candidates,
                          impl_->budget, impl_->memory_cap, out);
    if (near.ok()) {
        for (const Candidate& c : near.value()) merged.push_back(c);
    } else if (near.code() != MeasureCode::Limit) {
        return near.code();  // Io / Invalid are not absorbed
    }
    // A `Limit` from the near scan means the memory cap stopped it; the exact
    // result already found is still returned (§9: exact search continues).

    std::sort(merged.begin(), merged.end(), candidate_less);
    merged.erase(std::unique(merged.begin(), merged.end(), candidate_same_key),
                 merged.end());
    return merged;
}

}  // namespace marp::v2
