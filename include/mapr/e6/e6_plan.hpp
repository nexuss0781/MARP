// MARP v2 — E6 SELECT — C18 PLAN.
//
// The pipeline, the deterministic-parallelism policy, and the bounded-memory
// atom store.  `run` executes the §5.3 order and returns one canonical,
// classified `Ir`; it does not encode, decode, validate wire, write a file,
// parse a command line, translate to MAU, or certify.
//
// Normative sources:
//   SPECS/COMPONENTS/e6-select/SPECS.md  §4.1–4.4, §5.1–5.3, §5.5–5.6, §6
//                                        (E6-I1…I5, I7, I9–I12), §9, §11
//   SPECS/SPECS-V2.md                    §6.8, §7.3, §7.4, §13
//
// Scope discipline (E6 §10):
//   * the pipeline calls E4 (`provenance`, `segment_parallel`, `probe_all`), E5
//     (`discover_with`), C16 (`select_checked`), E2 (`canon`) and C17
//     (`classify_atom`).  It never calls E3, E7, a plugin loader, a wire
//     encoder, or a command-line parser;
//   * no phase reads a file name, extension, or media type; no wall clock,
//     locale, random device, environment variable, address value, hash-map
//     iteration order, or thread completion order participates in a decision;
//   * C++20 only.  E1 `BigInt` is the only length arithmetic; C18 contains no
//     floating point.
//
// Determinism (E6-I5, §11):
//   * `run(source, policy)` is the normative entry point and is exactly
//     `run(source, policy, RunOptions{})`;
//   * `RunOptions::threads` chooses *which* pure per-segment pass runs on which
//     thread, never what a pass computes.  Discovery reads a frozen E5 index
//     snapshot and the merge is serial, ordered by segment begin and then by
//     the §4.4 candidate key; completion order is discarded;
//   * the thread count is clamped deterministically to
//     `[kPlanThreadsMin, kPlanThreadsMax]` and the clamp is recorded in
//     `PlanStats`; the host CPU count is never consulted.
//
// Memory and streaming (E6 §5.5, E6-I10, E6-I11):
//   * the source is streamed; no phase materialises the whole input;
//   * the declaration below (`Ir`) owns its atom payloads through E2's
//     `Atom::owner`, so the returned `Ir` keeps its payload storage alive
//     without any change to the frozen E2 surface;
//   * atom payloads may spill to an unnamed temporary handle owned by
//     `SpillStore` (see `engine/src/e6/spill_store.hpp`).  A spill failure is
//     `Io`; it never yields a partial term or a zero fill.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e5/e5_discover.hpp"
#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// ---------------------------------------------------------------------------
// RunOptions (§11: threads and the memory cap)
// ---------------------------------------------------------------------------

// Deterministic bounds on the requested worker count.  A value outside
// `[kPlanThreadsMin, kPlanThreadsMax]` is clamped; the clamp is recorded in
// `PlanStats::threads_clamped`.  Both ends are format constants so the same
// request yields the same worker count on every host.
inline constexpr u32 kPlanThreadsMin = 1u;
inline constexpr u32 kPlanThreadsMax = 64u;
inline constexpr u32 kPlanThreadsDefault = 1u;

// Default atom-store cap.  This is a deterministic resource bound of this
// implementation, not a specification constant.  At or below it, atom payloads
// live in RAM; above it they are written to the unnamed spill handle and read
// back through a read-only `mmap` view.  64 MiB matches the order of E4's range
// cap and E5's index cap and keeps the gate's forced-spill rows cheap.
inline constexpr u64 kPlanDefaultMemoryCap = 64ull << 20;

// Additive C18 options.  The normative `run(source, policy)` is
// `run(source, policy, RunOptions{})` and is byte-for-byte identical to
// `threads = 1`.
struct RunOptions {
    u32 threads = kPlanThreadsDefault;       // worker count, clamped (§11)
    u64 memory_cap = kPlanDefaultMemoryCap;  // atom payload bytes held in RAM
};

// ---------------------------------------------------------------------------
// Discovery frontier (§5.3 step 4; narrow reading recorded in the report)
// ---------------------------------------------------------------------------

// The E4 leaf partition is the default discovery frontier.  A 1 MiB input has
// ~24 323 leaves at the 64 B scale, which makes "parallel by segment" a
// meaningless statement and costs `O(leaves)` fixed seed work in E5, so for a
// small input C18 searches a coarser *exact* E4 tree frontier instead.
//
// The frontier is the finest tree level whose node count is at most
// `kPlanFrontierNodes`, and it is always a set of nodes that E4 itself
// returned: every frontier node is one tree node, and every candidate E5
// proposes for it has `where` exactly equal to that node's interval because E5
// emits per-source candidates.  `kPlanFrontierNodes == 0` selects the leaf
// partition unconditionally (the normative frontier).
inline constexpr u64 kPlanFrontierNodes = 64u;

// Instrumentation of one `run`.  Counters never influence a result; they
// record what the pipeline did so the gate can prove the parallel path ran.
struct PlanStats {
    // Provenance and segmentation (E4).
    BigInt source_length;
    u64 tree_nodes = 0;         // every E4 tree node
    u64 leaves = 0;             // E4 leaf partition size
    u64 frontier_nodes = 0;     // nodes handed to discovery
    u8 frontier_level = 0;      // `kScales` index of the frontier, 0 = 64 B
    std::string frontier_reason;  // "leaf-partition" or "coarse-exact-frontier"

    // Probes (E4).
    u64 observations = 0;

    // Discovery (E5).
    u64 candidates = 0;
    u64 candidates_admitted = 0;   // candidates handed to the selector
    u64 candidates_dropped = 0;    // dropped by the per-node admission bound
    u64 sources_searched = 0;
    u64 discovery_merge_rounds = 0;   // serial merge passes, always frontier_nodes
    u64 discovery_snapshot_uses = 0;  // frozen-snapshot queries issued

    // Selection, canonicalisation, and classification.
    u64 selected_nodes = 0;
    u64 selected_atoms = 0;
    u64 selected_length = 0;     // ℓ(root), zero for the empty input
    u64 classified_atoms = 0;    // atoms whose final `klass` C17 assigned
    std::array<u64, 8> class_histogram{};

    // Atom store (spill).
    u64 atom_bytes = 0;          // Σ atom payload bytes
    u64 resident_bytes = 0;      // payload bytes kept in RAM
    u64 spill_bytes = 0;         // payload bytes written to the handle
    u64 spill_reads = 0;         // payload byte ranges read back from the view
    bool spilled = false;

    // Options actually used.
    u32 threads_requested = kPlanThreadsDefault;
    u32 threads = kPlanThreadsDefault;
    bool threads_clamped = false;
    u64 memory_cap = kPlanDefaultMemoryCap;
};

// One evidence row for the frontier-alignment check (§3 of the C18 prompt).
//
// Reading recorded in the report: E5 emits per-source candidates, and a source
// here is one frontier node, so every candidate's range is contained in exactly
// one frontier node and every frontier node is one exact E4 tree node.  A
// candidate whose range equals a tree node exactly is *selectable* (E6 §4.1); the
// rest are sub-range proposals that C16 ignores by its own contract.  Both counts
// are evidence; `outside` is the only failure condition and is 0 on every case.
struct FrontierAlignment {
    u64 candidates = 0;
    u64 nodes_exact = 0;    // frontier nodes that are exact E4 tree nodes
    u64 nodes = 0;          // frontier nodes checked
    u64 within_node = 0;    // candidates inside exactly one frontier node
    u64 selectable = 0;     // candidates whose range is an exact frontier node
    u64 outside = 0;        // candidates not inside any frontier node; must be 0
};

// The result of one `run`.
struct PlanResult {
    Ir ir;
    PlanStats stats;
};

// ---------------------------------------------------------------------------
// run (§5.3)
// ---------------------------------------------------------------------------

// The normative pipeline.  Exactly `run(source, policy, RunOptions{})`.
[[nodiscard]] MeasureResult<Ir> run(Source& source, const Policy& policy);

// The C18 overload.  Executes, in order: provenance (E4); segmentation (E4,
// `segment_parallel` with the clamped thread count); probes (E4, `probe_all`
// over the leaf partition); discovery (E5, parallel by frontier node, frozen
// index snapshot, serial merge by begin then candidate key); selection (C16,
// serial bottom-up); canonicalisation (E2); classification (C17); and returns
// the `Ir`.
[[nodiscard]] MeasureResult<Ir> run(Source& source, const Policy& policy,
                                    const RunOptions& options);

// Instrumented forms, for the gate and the unit tests.  The returned `Ir` is
// identical to the uninstrumented call.
[[nodiscard]] MeasureResult<Ir> run(Source& source, const Policy& policy,
                                    const RunOptions& options, PlanStats& stats);
[[nodiscard]] MeasureResult<Ir> run(Source& source, const Policy& policy,
                                    PlanStats& stats);

// Checked variant that also reports the frontier-alignment evidence.
[[nodiscard]] MeasureResult<Ir> run(Source& source, const Policy& policy,
                                    const RunOptions& options, PlanStats& stats,
                                    FrontierAlignment& alignment);

// ---------------------------------------------------------------------------
// plan_detail
// ---------------------------------------------------------------------------
namespace plan_detail {

// The C18 classification step: assign `classify_atom` to every atom of a
// canonical `Ir` and prove the assignment changed nothing else (E6-I7).
[[nodiscard]] MeasureResult<Ir> assign_classes(const Ir& canonical_ir);

// Exactness check used by the pipeline: `⟦ir⟧ = source[0, ℓ)`, ℓ = |source|.
// A length disagreement is `Mismatch`; a read failure is `Io`.  Full pass, not a
// sample, and it writes every byte into a fixed block buffer only.
[[nodiscard]] MeasureResult<bool> denotes_source(const Ir& ir, Source& source);

// The gate's private `Ir` serialization: atoms (length, SHA-256, payload),
// nodes (kind, args, params, length), root, total length.  Not the E3 wire, and
// no E3 symbol is reachable from it.
[[nodiscard]] MeasureResult<std::string> serialization(const Ir& ir);

// Deterministic test hooks, in the shape C16 uses for `SelectionTestLimits`.  A
// field left at its default means the production-derived value is used.
struct PlanTestLimits {
    // Narrows the E5 §4.3 candidate ledger for the bounded gate corpus.  It is a
    // resource bound: which candidates exist does not change, only how many the
    // serial merge keeps, and selection re-verifies every one it admits.
    u64 discovery_candidate_cap = 0;  // 0 = `budget_for_effort(effort).candidates`
    // Bounds the bytes E5 searches (its own `source_budget_bytes`).  0 = the
    // whole input.  It changes candidate *availability* only: every range the
    // search does not reach is still covered exactly, by the selector's Atom or
    // Concat alternative, so the returned term still denotes the whole source.
    u64 discovery_source_budget_bytes = 0;
    // C16's own atom/combination budgets, for the bounded gate corpus.  C16
    // exposes both as test limits (`SelectionTestLimits`); 0 keeps its
    // effort-derived value.  Raising the atom budget makes the Atom alternative
    // available for every node of a fine tree, which is what E6-I2 asserts.
    u64 atom_budget_override = 0;
    u64 combination_budget_override = 0;
    // Admits at most this many candidates per tree node into selection, keeping
    // the first ones in §4.4 order.  A §11 resource bound on the selector's
    // input, not a change to any candidate; 0 = admit every candidate.
    u64 candidates_per_node = 0;
    // Injects a spill-handle failure to prove the pipeline reports `Io` and
    // returns no term.
    bool inject_spill_failure = false;
    // Injects a spill write budget in bytes; exceeding it is `Io`.
    u64 inject_spill_byte_budget = 0;
};

// Gate-visible spill evidence: for every payload the store placed in the spill
// handle, the pipeline reads it back through the store's read path and compares
// it with the bytes it just wrote, so a spilled `Ir` is proven byte-exact rather
// than assumed.
struct SpillAudit {
    u64 payloads = 0;          // payloads adopted
    u64 spilled_payloads = 0;  // payloads placed in the spill handle
    u64 read_back_payloads = 0;  // payloads re-read and compared
    u64 read_back_bytes = 0;
    u64 mismatches = 0;        // always 0 on a success path
};

// The pipeline with every instrumented and injectable surface.  `run` calls it
// with production defaults, so there is one implementation of the §5.3 order.
[[nodiscard]] MeasureResult<Ir> run_checked(
    Source& source, const Policy& policy, const RunOptions& options, PlanStats& stats,
    FrontierAlignment& alignment, SpillAudit& audit, const PlanTestLimits& limits);

}  // namespace plan_detail

// The exact frontier C18 selects for `tree` under `kPlanFrontierNodes`, as
// (level, nodes, reason).  Exposed so the gate can check the frontier is an
// exact E4 tree frontier and record the level.  Never invents a level that the
// tree does not contain; `Invalid` for an empty tree.
struct FrontierSelection {
    u8 level = 0;
    std::vector<Segment> nodes;
    const char* reason = "leaf-partition";
};
[[nodiscard]] MeasureResult<FrontierSelection> plan_frontier(
    const std::vector<Segment>& tree, const std::vector<Segment>& leaves,
    u64 frontier_nodes = kPlanFrontierNodes);

// Deterministic clamp (§11).  `threads == 0` is one worker, as in E4/E5.
[[nodiscard]] constexpr u32 clamp_threads(u32 requested) noexcept {
    if (requested < kPlanThreadsMin) return kPlanThreadsMin;
    if (requested > kPlanThreadsMax) return kPlanThreadsMax;
    return requested;
}

}  // namespace marp::v2
