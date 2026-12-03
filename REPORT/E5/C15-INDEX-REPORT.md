# C15 — INDEX — Report

| Field | Value |
|---|---|
| **Work item** | C15 `INDEX`, sub-component 4 of 4 of E5 `STRUCTURE` |
| **Branch** | `arena/2683903d-marp` |
| **Base** | `e9b21fb867de633560cd730e885b1cd9a4787976` (`h2-gates`) |
| **Scope** | Deterministic cross-segment / cross-scale reference index keyed `(length, SHA-256)`; exact duplicates (earliest byte-equal entry, fragment re-use, §4.2 re-verification); aligned near duplicates (`Xor(base_fragment, Atom(residual))`, non-exact hits dropped); constructed digest collisions retained distinctly; frozen snapshot; entry and memory caps; error taxonomy |
| **Status** | C15 complete: `.github/workflows/e5-c15.yml` is green on the implementation/evidence commit. **E5-G is not claimed**: the integrated structure gate, the combined E5 corpus, and E4-G acceptance remain |
| **CI run** | `MARP E5 C15 INDEX CI`. Implementation/evidence run **47182421801** (both jobs green): https://github.com/nexuss0781/MARP/actions/runs/47182421801 . The report-metadata commits that record this PR link are re-validated by the follow-up runs shown in this PR's checks — run **47183383979** at `61c75df` and run **47191088363** at `62b3561`, both green: https://github.com/nexuss0781/MARP/actions/runs/47191088363 . Each of those runs executes `Regenerate C15 evidence and require byte-identical artefacts` (`git diff --exit-code` over `C15-INDEX.tsv`, `C15-INDEX.log`, `SHA256SUMS`) and an independent rerun plus a sanitizer run, so the committed evidence/log/manifest/report at their commit match the run byte for byte: `C15-INDEX.tsv` and `C15-INDEX.log` are identical across every run, and only `SHA256SUMS` moves because it hashes this report. Every check on the PR is green, including all earlier C03–C14 / E2-G / E3-G / H3 / H4 workflows: no regressions. |
| **PR** | https://github.com/nexuss0781/MARP/pull/27 — opened against `h2-gates`. The PR body links the authoritative green CI run and states that the committed evidence/log/manifest/report match it. |

## 1. Environment

- Local: GCC 12.2.0 (Debian 12), GNU Make 4.3. GoogleTest is compiled from `google/googletest` into `/tmp/gtest-install` (CMake is unavailable in the local sandbox; CI builds it with CMake exactly as the C12/C13/C14 workflows do).
- CI: `ubuntu-latest`, `g++` from `build-essential`, GoogleTest built from source.
- Strict flags: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2` at `-O2`.
- Sanitizer target: `-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all`.
- No floating point, locale, clock, randomness, environment, or global mutable state anywhere in the C15 library.

## 2. Files added

| Path | Role |
|---|---|
| `include/mapr/e5/e5_index.hpp` | `RefEntry{Segment where; Ir fragment;}`; `RefIndex` (PIMPL) with `snapshot`/`insert`/`insert_with_key`/`exact(_checked/_candidate)`/`near(_checked/_candidates)`/`propose`/`clear`/`stats`/`entry_count`; `RefIndexStats`, `ExactScanStats`, `NearScanStats`; `kDefaultIndexMemoryCap`; the spec readings R1–R7 |
| `engine/src/e5/e5_index.cpp` | The index: canonical entry storage, `(length, digest)` buckets, exact byte-compare scan, aligned-XOR near scan, merged proposal in the §4.4 total order, copy-on-write `detach()` snapshots, budget and memory accounting |
| `engine/src/e5/c15_gate.cpp` | Deterministic fixture gate with an independent expander, witness ground truth, a constructed digest collision, denotation and snapshot checks, thread-identity runs, TSV/log/SHA256SUMS writer, `--verify` |
| `engine/tests/e5/e5_c15_index_test.cpp` | 31 GoogleTests, including an independent expander and gate-only key-hook collision tests |
| `engine/Makefile.c15` | Isolated C15 build, sanitizer, evidence, determinism, isolation, and check targets |
| `.github/workflows/e5-c15.yml` | C15 CI: source boundary, build, tests, evidence regeneration, repeat run, sanitizer, 1-vs-4 threads, prior-manifest regression |
| `specs_and_reports/v2/gates/C15-INDEX.tsv` | 60 harness-written gate rows, all PASS |
| `specs_and_reports/v2/logs/C15-INDEX.log` | Deterministic gate log |
| `specs_and_reports/v2/evidence/C15/SHA256SUMS` | Manifest of the C15 source, build, workflow, report, and evidence files |
| `REPORT/E5/C15-INDEX-REPORT.md` | This report |

No frozen E1/E2/E4/C12/C13/C14 file is modified. C15 links `e5_grammar.cpp` unchanged for the shared §4.2 `verify_candidate` predicate and `canonical_key`, and reuses E1/E2/E4 without reimplementing anything from H1–H4/E1–E4/C12–C14.

## 3. Implementation

### 3.1 Storage

`RefEntry` holds an earlier `Segment` and the self-contained `Ir` that was already verified on it — **by value**, never a node id: an `Ir` node id is meaningful only inside one fragment, so a stored id would break the moment a candidate is spliced into a different fragment (which is exactly what the near path does). Earlier payload bytes are *not* stored twice: every comparison reads them back through the `Source`.

Entries live in canonical order `(where.begin, length, sha256, canonical_key)` (R7) — a function of the inserted set, not of the call order. Buckets are `(length, SHA-256)` → entry ordinals; the ordinals are re-sorted by stored order before a byte comparison, so the *earliest* byte-equal entry wins even when entries were inserted in another order.

### 3.2 Insertion

`insert(candidate)` enforces everything checkable without a source (R1): the `verified` flag, well-formedness, canonicality, and `ℓ(fragment) = |where|`. It computes the entry's key digest from the fragment's own denotation (one streaming evaluation), then files the entry under `(length, digest)`. An entry equal on `(where, length, digest)` merges instead of duplicating. `index_candidates` bounds the entry count and the per-query near-result count; exceeding it is `Limit` (and `stats.refused`). `insert_with_key` is the gate-only hook that forges a key; it is what makes a real §5.4 digest collision testable (`SHA-256` collisions are not constructible).

### 3.3 Exact search

`exact_checked` looks up `(length, digest(window))`, sorts the bucket into stored order, and byte-compares each entry's stored payload — read from the `Source` — against the window. The digest is only a filter: the first entry whose **bytes** match is returned (E5-I12). An entry whose range equals the query range is skipped (R2). `exact_candidate` re-verifies the re-used fragment on the new range through the shared §4.2 predicate before it is accepted, and the returned candidate carries the query's `Segment` in `where`, the earlier range in `witness.a_begin`, and the payload key digest in `witness.sha256`.

### 3.4 Near search

`near_checked`/`near_candidates` walk the entries in canonical order, keep equal-length bases only, and for each base construct `Xor(base_fragment, Atom(residual))` with `residual = window ⊕ src[entry.where]` over aligned offsets. The residual is **never assumed sparse**: it is materialised in full and always produces a candidate. A zero residual is the exact path's job and is counted, not proposed. Every proposal goes through the shared §4.2 verifier; anything that does not expand to the window byte for byte is dropped and counted, never returned. The base fragment is carried over unchanged — no node re-allocation, so a 1 MiB `Repeat` base becomes a 1 MiB near candidate.

### 3.5 Merged proposal, ordering, snapshot

`propose` merges the exact candidate (if any) with the near set, sorts by the §4.4 total order, and removes duplicates. A `Limit` from the near scan is absorbed: the exact result still stands (exact search never consults the memory cap — this is what §9's "the exact search continues" means). `Io` and `Invalid` are never absorbed.

`snapshot()` returns a `RefIndex` sharing the current entries. A later mutation on the source (`insert`, `insert_with_key`, `clear`) calls `detach()`, which clones the control block and then the entry list and buckets when they are still shared — so a snapshot never observes a later insertion. Search reads only the shared immutable state and is thread-safe; this is the frozen snapshot §11 requires for parallel query with serial insertion.

## 4. Results

`engine/bin/e5_c15_tests` — **31/31 PASS**, under ASan/UBSan too.

`engine/bin/c15_gate --root ..` — **60/60 rows PASS**, in the project's 8-column schema (`check`, `fixture`, `item_id`, `input_sha256`, `expected`, `actual`, `verdict`, `log`). Fixtures:

| Fixture | What it proves |
|---|---|
| `C15-EXACT` | exact duplicate → earliest byte-equal entry; fragment re-used unchanged and re-verified on the new range; witness `a_begin`/`b_begin`/`len`/`sha256`; self-query skipped; absent payload misses |
| `C15-EXACT-EARLIEST` | of two stored copies, the earliest range wins; reversed insertion order gives the identical answer |
| `C15-NEAR` | aligned near duplicate → `Xor` root, verified, residual far from sparse (2 bytes set in 256), witness digest `SHA-256(A‖B)` |
| `C15-NEAR-DROP` | a proposal whose XOR does not expand to the window is dropped, never returned |
| `C15-NEAR-ZERO` | an aligned zero residual is not proposed as near; the exact path answers |
| `C15-COLLISION` | two entries under one constructed key, retained, never merged, never accepted by digest alone; the byte-equal entry is found after both are compared; the self range is skipped |
| `C15-CROSSREF` | a reference found from a coarse segment and one from a fine segment both carry the *query* segment's identity |
| `C15-DENOTATION` | with the index on, 3 candidates, all byte-exact; with an empty index, 0 — availability and size change, denotation does not (E5-I8) |
| `C15-DETERMINISM` | forward vs reversed insertion, two runs, and 1-vs-4 threads produce byte-identical candidate streams; a snapshot does not see a later insertion; `clear` forgets while snapshots keep their view |
| `C15-BUDGET` | `index_candidates = 2` stores 2 entries and refuses 4 with `Limit` |
| `C15-BUDGET-MEMORY` | a memory cap that cannot cover one read is `Limit` for near while the exact search continues; a cap of exactly one read fits |
| `C15-ERRORS` | `Io` from an unreadable source on both paths; `Invalid` for reversed, empty, and length-mismatched ranges and for an unverified insert; a duplicate insert merges |
| `C15-SUMMARY` | every returned candidate re-expands byte-exactly by an independent expander, the total order holds, entries and stored bytes are accounted for |

The gate's expander is written independently of E2 evaluation (same kinds, separately coded, no shared code), so "expands exactly" is not a tautology. The TSV, log, and manifest are written atomically and reproduced byte for byte by a second run and by the sanitizer build.

Local verification commands:

```
cd engine
make -f Makefile.c15 c15-all -j4
./bin/e5_c15_tests --gtest_color=no
make -f Makefile.c15 c15-isolation
make -f Makefile.c15 c15-evidence
make -f Makefile.c15 c15-verify-evidence
make -f Makefile.c15 c15-test-san
make -f Makefile.c15 c15-determinism
```

### Determinism

- Insertion order is fixed: segments in `where.begin` order, then candidate order; the gate and the tests both build the index in forward and reversed orders and compare the full candidate fingerprints.
- No hash-map iteration reaches the output: buckets are ordered containers consulted by key, and the near scan walks the canonical entry list.
- Query uses a frozen snapshot; insertion is serial. The gate runs 4 queries on 1 thread and on 4 threads and requires byte-identical results.

## 5. Spec readings and decisions

The spec text leaves the following open; each was resolved narrowly and is recorded here (also in the header as R1–R7).

1. **R1 — `insert` has no `Source`.** §5.4 says an entry is inserted only after §4.2 verification, but the index contract given in the header has no source at insertion time. Resolution: `insert` re-checks the *checkable* preconditions (verified flag, WF, canonical, length) and derives the key from the fragment's own denotation; the §4.2 guarantee for the *stored* bytes is then enforced on every query result, which is where a fragment that denotes something other than its range would matter (E5-I12). The gate exercises exactly that trap (`C15-NEAR-DROP`).
2. **R2 — "earlier range".** A query at the stored entry's own range returns nothing; a self reference is not a cross-segment reference. Overlapping and later ranges are eligible.
3. **R3 — witness digest.** `witness.sha256` is the payload digest. For the exact path that is the stored key (`SHA-256(A)`); for the near path the resulting payload is the *pair* of streams `A‖B`, so the witness digest is `SHA-256(A‖B)` — the digest of the bytes the candidate denotes.
4. **R4 — no sparsity heuristic.** The near path proposes every equal-length base, including residuals with a single set byte. Whether a residual is worth keeping is a size decision (E6's authority, E5-I10); C15 verifies and proposes.
5. **R5 — two caps.** `index_candidates` bounds entries and near results; a separate memory cap (`kDefaultIndexMemoryCap = 64 MiB`) bounds the payload bytes one near scan reads. `near(src, where, window, max)` always uses `kDefaultIndexMemoryCap`; `near_checked(..., memory_cap, ...)` takes an explicit cap for evidence and for callers that want to tighten it.
6. **R6 — snapshot.** `snapshot()` shares the current state; mutation detaches (copy-on-write). A snapshot is immutable evidence of the entries at the time it was taken.
7. **R7 — stored order.** `(where.begin, length, sha256, canonical_key)`: the §5.4 collision order extended to a total order. It is a function of the inserted set, so permuted insertion is byte-identical.

Additional decisions:

- **`insert_with_key` is gate-only.** A real `SHA-256` collision does not exist, so the collision requirement can only be satisfied structurally. The hook forges the key while still enforcing every other insert precondition; the library's lookup and comparison path is unmodified, and the test proves the forged-key bucket behaves exactly as §5.4 requires (retained, never merged, byte-compared, never hash-accepted).
- **`detach()` is private.** Copy and move share the control block; detaching is an implementation detail of mutation, not part of the public contract.
- **Near-result ordering** uses the same `candidate_less`/`candidate_same_key` pair as C12/C14, so the merged proposal has one total order across sub-components.
- **`Limit` on `propose`.** If the near scan hits the memory cap, `propose` returns what the exact path found. Returning `Limit` there would delete a legitimate exact reference because an unrelated near scan ran out of budget; §9 says the exact search continues.

## 6. Limitations and handoff to E5-G

- C15 is not E5-G. It does not run the integrated E5 corpus, does not compute coverage, and does not claim the E5 epic. E4-G acceptance is a precondition, already satisfied by the frozen E4 work.
- The index is in-memory and per-encode-run by design (§5.4): it is built from the segments of one run and discarded. Cross-run deduplication is out of scope.
- The near path is exhaustive over equal-length bases. There is no pruning structure beyond the `(length, digest)` buckets for the exact path; the memory cap exists to keep the exhaustive scan bounded, and `index_candidates` bounds the result set. A production index would order bases by cheap similarity first; that is a size/effort decision (E6) and is deliberately not taken here.
- The memory cap counts payload bytes read, not heap bytes retained by the built candidates; the candidates are owned by the caller and are bounded by `index_candidates`.
- `kMaxIndexPayload` (256 MiB) bounds one read; a window larger than that is `Limit`, not a partial comparison.
- Handoff to E5-G: the index contributes candidates with `Origin::IndexExact` / `Origin::IndexNear` and family 0; the E5-G gate must compare them against C12–C14 candidates, confirm the denotation invariance (E5-I8) over the integrated corpus, and verify that removing the index changes only candidate availability and size.
