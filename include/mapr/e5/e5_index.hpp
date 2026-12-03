// MARP v2 — E5 STRUCTURE — C15 INDEX.
//
// Normative sources:
//   SPECS/COMPONENTS/e5-structure/SPECS.md §4.1–4.6, §5.4, §5.5–5.6, §6, §8, §9,
//                                          §11
//   SPECS/SPECS-V2.md §6.7 (M6)
//
// C15 owns cross-segment and cross-scale sharing through a deterministic
// reference index keyed by `(length, SHA-256)`:
//
//   family 0  IndexExact  duplicate reference
//             the new candidate reuses the earlier entry's fragment unchanged,
//             with `where` set to the new range, after §4.2 re-verifies it
//   family 0  IndexNear   aligned XOR reference
//             the new candidate is `Xor(base_fragment, Atom(residual))` where
//             `residual = window ⊕ src[entry.where]` over aligned offsets
//
// The index stores **earlier ranges and their already-verified fragments**,
// never node ids: a node id is meaningful only inside one `Ir`, and each
// `Candidate.fragment` is self-contained.  Earlier bytes are read back from the
// `Source`, never stored twice.
//
// C15 proposes candidates.  It never chooses a root term, never compares
// candidates by cost, never classifies atoms, never writes wire, never
// translates to MAU, and never links E3/E6/E7.  Removing the index changes only
// candidate availability and size, never any denotation (E5-I8).
//
// Spec readings recorded in REPORT/E5/C15-INDEX-REPORT.md §5:
//
//   R1  `insert` is called only with a verified candidate (§5.4).  It cannot
//       re-read the source, so it enforces what is checkable without one — the
//       `verified` flag, WF, canonicality, and `ℓ(fragment) = |where|` — and
//       computes the entry's payload digest from the fragment's own denotation
//       (one streaming evaluation).  A fragment that is well formed but denotes
//       something other than its claimed range is caught later, by the §4.2
//       re-verification of every query result (E5-I12).
//   R2  A query never returns the entry whose range is exactly the query range:
//       a self-reference would propose the candidate that produced the entry,
//       at its own range, which is not a cross-segment reference.  Overlapping
//       and later-in-the-source entries are eligible; "earlier" is insertion
//       order, which §11 fixes as segment begin then candidate key.
//   R3  `witness.sha256` is the digest of the payload the candidate denotes
//       (§5.4: "its `witness.sha256` the payload digest").  `witness.a_begin`
//       is the earlier range, `witness.b_begin`/`witness.len` the query range.
//   R4  The near path proposes an aligned `Xor` for every equal-length base in
//       canonical entry order.  It applies no sparsity heuristic: which
//       residual is worth keeping is a size decision, and size is E6's
//       authority (E5-I10).  Verification decides every proposal.
//   R5  `index_candidates` bounds the entry count and the near-result count; a
//       separate memory cap (`kDefaultIndexMemoryCap`) bounds the payload bytes
//       one near scan reads.  Exceeding either is `Limit` on the checked paths;
//       exact search never consults the memory cap (§9).
//   R6  `snapshot()` returns a `RefIndex` that shares the current entries
//       immutably: a later `insert` on the source detaches (copy-on-write), so
//       a snapshot never observes later insertions.  This is the frozen
//       snapshot §11 requires for parallel search; insertion happens in the
//       serial merge.
//   R7  The stored order is `(where.begin, length, sha256, canonical_key)` —
//       the collision order of §5.4 extended to a total order by the fragment
//       key.  It is a function of the inserted set, not of the call order, so
//       permuted insertion produces a byte-identical index.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// ---------------------------------------------------------------------------
// Storage (E5 §5.4, §8)
// ---------------------------------------------------------------------------

// An earlier range and the self-contained fragment already verified on it.
struct RefEntry {
    Segment where;
    Ir fragment;
};

// Default cap on the payload bytes one near scan reads (R5).  It is a resource
// bound of this implementation, not a property of the index key: 64 MiB is the
// same order as E4's own range cap and keeps a scan of a 16 MiB window over
// many bases bounded.
inline constexpr u64 kDefaultIndexMemoryCap = 64ull << 20;

// ---------------------------------------------------------------------------
// Instrumentation (E5 §5.4 / §11 evidence support)
// ---------------------------------------------------------------------------
//
// Counters never influence a candidate; they record work, hits, and drop
// reasons.
struct RefIndexStats {
    u64 insertions = 0;      // insert()/insert_with_key() calls that passed validation
    u64 entries = 0;         // stored entries
    u64 merged = 0;          // an entry with the same key already existed
    u64 refused = 0;         // Limit refusals (entry cap or memory cap)
    u64 stored_bytes = 0;    // Σ entry window lengths
};

struct ExactScanStats {
    u64 bucket_entries = 0;  // entries sharing (length, digest) with the window
    u64 byte_compared = 0;   // entries whose stored payload was byte-compared
    u64 skipped_self = 0;    // entries equal to the query range (R2)
    bool found = false;      // a byte-equal entry was returned
};

struct NearScanStats {
    u64 entries_considered = 0;  // entries examined
    u64 bytes_read = 0;          // earlier payload bytes read from the source
    u64 skipped_length = 0;      // unequal length: no aligned window
    u64 skipped_self = 0;        // entries equal to the query range (R2)
    u64 zero_residual = 0;       // residual all zero: the exact path's job
    u64 bases = 0;               // bases that reached §4.2 verification
    u64 dropped = 0;             // proposals §4.2 rejected, never returned
    u64 candidates_verified = 0; // proposals that verified, before the cap
    u64 candidates = 0;          // returned after the cap
    u64 entry_cap = 0;           // max_candidates after clamping to the budget
    bool memory_capped = false;  // the memory cap stopped the scan
};

// ---------------------------------------------------------------------------
// RefIndex (E5 §5.4, §8)
// ---------------------------------------------------------------------------
//
// The index is per encode run, not per segment; cross-segment and cross-scale
// references are allowed.  `insert` is the only mutator besides `clear`, and it
// is serial by contract (§11: insertion happens in the serial merge).
class RefIndex {
public:
    RefIndex();
    explicit RefIndex(const Budget& budget,
                      u64 memory_cap = kDefaultIndexMemoryCap);
    ~RefIndex();

    // Copying shares the immutable entry set (R6): a copy taken before an
    // insertion never observes it.  `snapshot()` is the explicit spelling.
    RefIndex(const RefIndex&) noexcept;
    RefIndex& operator=(const RefIndex&) noexcept;
    RefIndex(RefIndex&&) noexcept;
    RefIndex& operator=(RefIndex&&) noexcept;

    // Frozen snapshot for parallel search (R6).
    [[nodiscard]] RefIndex snapshot() const { return *this; }

    // Called only with a verified candidate (§5.4); the fragment is stored by
    // value.  `Invalid` when the candidate is not verified, when its range is
    // reversed or empty, or when its fragment fails WF/canonicality or does not
    // have the range's length.  `Limit` when the entry cap or the memory cap
    // would be exceeded (R5); `Io` never occurs here (no source).
    [[nodiscard]] E5Result<void> insert(const Candidate& candidate);

    // Evidence hook (C15 gate only).  Records `entry` under an explicitly
    // supplied key digest instead of the digest of its denotation.  The library
    // path (`insert`) never calls it; it exists so the gate can build the
    // digest-collision and dishonest-payload states that SHA-256 makes
    // unconstructible out of production bytes.  It enforces the same
    // WF/canonicality/length checks and the same caps.
    [[nodiscard]] E5Result<void> insert_with_key(
        const RefEntry& entry, std::span<const u8, 32> key_digest);

    // §8 shape: the earliest entry whose stored payload compares byte-equal to
    // `window`.  A digest hit is only a filter; the payload is always
    // byte-compared (§5.4, E5-I12).  Returns nothing on a miss, on a read
    // failure, or when no entry byte-matches; `exact_checked` reports `Io`.
    [[nodiscard]] std::optional<RefEntry> exact(Source& src, Segment where,
                                                std::span<const u8> window) const;
    [[nodiscard]] E5Result<std::optional<RefEntry>> exact_checked(
        Source& src, Segment where, std::span<const u8> window,
        ExactScanStats* stats = nullptr) const;

    // The verified `IndexExact` candidate for `window`, or nothing.
    [[nodiscard]] E5Result<std::optional<Candidate>> exact_candidate(
        Source& src, const Segment& where, std::span<const u8> window,
        ExactScanStats* stats = nullptr) const;

    // §8 shape: the earlier entries whose aligned XOR against `window` yields a
    // verified candidate, in canonical order.  At most `max_candidates` bases
    // are returned; every returned base corresponds to a candidate that passed
    // §4.2.
    [[nodiscard]] std::vector<RefEntry> near(Source& src, Segment where,
                                             std::span<const u8> window,
                                             u32 max_candidates) const;

    // Checked near form: `Limit` when the memory cap stopped the scan (R5),
    // `Io` when an earlier range cannot be re-read.
    [[nodiscard]] E5Result<std::vector<RefEntry>> near_checked(
        Source& src, Segment where, std::span<const u8> window,
        u32 max_candidates, u64 memory_cap = kDefaultIndexMemoryCap,
        NearScanStats* stats = nullptr) const;

    // The verified `IndexNear` candidates for `window`, ordered by §4.4.
    // `Limit` is not produced here: the scan is bounded by `max_candidates`
    // (clamped to `index_candidates`) and by the index's memory cap, whose
    // effect is recorded in `stats` instead of discarding verified results.
    [[nodiscard]] E5Result<std::vector<Candidate>> near_candidates(
        Source& src, const Segment& where, std::span<const u8> window,
        u32 max_candidates, NearScanStats* stats = nullptr) const;

    // Exact plus near, merged and ordered by §4.4 (E5-I4).  This is the shape
    // the encode run's serial merge consumes.
    [[nodiscard]] E5Result<std::vector<Candidate>> propose(
        Source& src, const Segment& where, std::span<const u8> window,
        u32 max_candidates, NearScanStats* stats = nullptr) const;

    void clear();

    [[nodiscard]] const RefIndexStats& stats() const noexcept;
    [[nodiscard]] u64 entry_count() const noexcept;
    [[nodiscard]] const Budget& budget() const noexcept;

    // The memory cap this index applies to near scans and to stored bytes (R5).
    [[nodiscard]] u64 memory_cap() const noexcept;

private:
    struct Impl;
    // Makes this handle's control block private before a mutation (R6/S2).
    void detach();

    std::shared_ptr<Impl> impl_;
};

}  // namespace marp::v2
