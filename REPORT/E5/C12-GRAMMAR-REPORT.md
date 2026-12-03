# C12 — GRAMMAR — Report

| Field | Value |
|---|---|
| **Work item** | C12 `GRAMMAR` + **C12-FIX** (non-zero segment offsets), sub-component 1 of E5 `STRUCTURE` |
| **Branch** | `arena/ecd575a2-marp` (C12-FIX; initial C12 landed from `arena/c864b07c-marp`) |
| **Base** | `c84a394c6c1ba7e8a4bdc48c06ff688b6ecededc` (`h2-gates`, post C13 and C14 merges) |
| **Scope** | Byte-token and bit-plane Re-Pair induction, exact desugaring, verification, budget ledger, candidate ordering, and absolute-offset segment translation (`C12-FIX`) |
| **Status** | C12 + C12-FIX complete: `.github/workflows/e5-c12.yml` is green with committed regenerated evidence. E5-G is **not** claimed: C15 and the integrated gate remain. |
| **CI run** | Initial C12 run **46934319605**: https://github.com/nexuss0781/MARP/actions/runs/46934319605. **C12-FIX** `MARP E5 C12 GRAMMAR CI` implementation/evidence run **47182978725** (both jobs green) at commit `44fd8e6f2c39a7073941d7be7e9c583d24da256f`: https://github.com/nexuss0781/MARP/actions/runs/47182978725 (with C13 run `47182978593` and C14 run `47182978512` also green). The report-metadata commit recording this PR link is validated by the follow-up run shown in PR #28's checks, which is the authoritative final run: the committed evidence/log/manifest/report at its commit match it byte for byte (`C12-GRAMMAR.tsv` and `C12-GRAMMAR.log` are byte-identical across the two runs; only `SHA256SUMS` tracks the report's hash line). |
| **PR** | https://github.com/nexuss0781/MARP/pull/28 — opened against `h2-gates`. The PR body links the authoritative green CI run and states that the committed evidence/log/manifest/report match it. |

## 1. Environment

- Local: GCC 12.2.0, GNU Make 4.3, GoogleTest built from `google/googletest` into `/tmp/gtest-install` (the repo's existing discovery order).
- CI: `ubuntu-latest`, `g++` from `build-essential`, GoogleTest built from source exactly as in the C11 workflow.
- Strict flags: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`.
- Sanitizer target: `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all`.

## 2. Files added

| Path | Role |
|---|---|
| `include/mapr/e5/e5_structure.hpp` | Shared E5 `Candidate`, `Witness`, `Origin`, `Budget`, `CandidateSet`, `GrammarStats`, `E5Result` alias and `budget_for_effort` |
| `include/mapr/e5/e5_grammar.hpp` | C12 `induce` entry points (required shape plus explicit-budget and instrumented overloads) |
| `engine/src/e5/e5_grammar.cpp` | Re-Pair induction, desugaring, verification, bit-plane proposal/discard, ordering |
| `engine/src/e5/c12_gate.cpp` | Deterministic fixture gate, independent expansion/reference checks, TSV/log/SHA256SUMS writer, `--verify` |
| `engine/tests/e5/e5_c12_grammar_test.cpp` | 16 GoogleTests including an independent Re-Pair reference and independent expansion |
| `engine/Makefile.c12` | Isolated C12 build, sanitizer, evidence, determinism, and isolation targets |
| `.github/workflows/e5-c12.yml` | C12 CI: source boundary, build, tests, evidence regeneration, repeat, sanitizer, 1-vs-4 threads |
| `specs_and_reports/v2/gates/C12-GRAMMAR.tsv` | 77 gate rows, all PASS |
| `specs_and_reports/v2/logs/C12-GRAMMAR.log` | Deterministic gate log |
| `specs_and_reports/v2/evidence/C12/SHA256SUMS` | Manifest of C12 source, build, workflow, and evidence files |

No E3/E6/E7 source or header is linked. No frozen E1/E2/E4 file is modified.

## 3. Implementation

### 3.1 Token alphabets

- Byte tokens are the segment bytes (`0..255`).
- Bit-plane tokens are the eight sequences `plane_j[i] = (b[i] >> j) & 1` (`j = 0..7`).

### 3.2 Re-Pair

The induction is the literal §5.1 procedure:

1. count adjacent pairs;
2. choose the greatest count, requiring `count >= 3`, ties by lexicographic pair order (token ids: literals `0..255`, then rule ids `256+` in creation order);
3. replace every non-overlapping occurrence left-to-right with a fresh rule symbol;
4. repeat until no pair reaches the threshold or the ledger is exhausted.

Implementation is a doubly linked token list plus ordered pair counts and occurrence sets (`std::map`/`std::set`, never hash iteration). A pass is sized **before** any mutation; if `grammar_rules` is zero or `grammar_tokens` is smaller than the number of replacements, induction stops with no partial rule. One rule costs one `grammar_rules` unit and one symbol per replacement costs one `grammar_tokens` unit.

### 3.3 Desugaring

Each surviving rule occurrence is built with E2 `Dag`:

- a rule whose expansion has exact minimal period `p` with `q = floor(L/p) >= 2` becomes `Repeat(child, q, L mod p)`, where `child` is the existing left/right subterm when it is the period, otherwise the canonical period bytes;
- otherwise a rule is a `Concat` of child subterms/literals, with adjacent literals forming canonical atoms;
- repeated identical subterms share one DAG node through `Dag::finish` interning.

The raw term is passed through E2 `canon` before the canonicality predicate, so `Concat` flattening, atom merging, repeat normalisation, and dedup are exactly E2's, not a second implementation.

### 3.4 Bit planes

Bit planes are a **proposal source only**. Each plane is induced independently, then reduced to a structural shape (literals are the only leaves; a rule is a binary shape node). The planes are *aligned* when all eight reduced shape sequences are identical. Aligned shapes are lifted position-wise to source bytes: a shape literal is the byte's eight plane bits, i.e. the original byte; a repeated pair becomes `Repeat`; differing pairs become `Concat`. The lifted candidate then goes through the same exact verifier.

If the plane shapes differ, every bit-plane rule is discarded with:

> `bit-plane rule structures differ across planes; the v2 algebra has no bit-plane transpose/selection node`

This is the §5.1/§14 parent gap: v2 has no bit-plane selection node and `Slice` is byte-addressed, so arbitrary plane rules are not approximated.

### 3.5 Verification

A candidate is accepted only when, in order:

1. the source range is re-read from `Source` (a failing read is an error, not an accepted candidate);
2. E2 `check_well_formed` passes;
3. E2 `check_canonical` passes;
4. `fragment.total_length == where.end - where.begin`;
5. `eval_stream` over the fragment equals a **fresh streaming read** of the declared source range, byte-for-byte (the construction buffer is released first, so verification never compares the fragment to the bytes it was built from).

Only then is `verified = true` set. Failures increment `dropped_candidates` and are never returned. `verified` is never set to false in a returned candidate. The same predicate is exposed as `verify_candidate(Source&, const Candidate&)` for gate/E5-G negative tests; it does not trust `candidate.verified`.

### 3.6 Candidate ordering

`(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)`, with `witness.sha256` the SHA-256 of the candidate's source bytes. This is a total order and is independent of discovery order, hash-map iteration, and thread count.

### 3.7 Budget ledger and errors

- `grammar_rules`, `grammar_tokens`, and `candidates` are consumed per trial; exhaustion stops induction and returns already-verified candidates (`budget_exhausted = true` in `GrammarStats`).
- Candidate cap: all discovered candidates are verified first; if their number exceeds `Budget::candidates`, the sorted prefix is retained and `MeasureCode::Limit` is returned. No unverified candidate is hidden behind the cap.
- `Io` when `Source::read` fails; `Invalid` for a segment outside `[0, L)`, `begin > end`, or effort outside `0..9`.
- The E5 spec writes `Result<T>`; the frozen E2 `Result<T>` has only `Ok/Invalid/Limit` and no `Io`. The project's `MeasureResult<T>` is the existing result type with `Ok/Io/Invalid/Limit`, so C12 uses `E5Result<T> = MeasureResult<T>`. This is a type-name realisation, not a new error semantics: `Mismatch` is never produced.
- `Policy` currently has only `effort` (E4 frozen). `budget_for_effort` uses the narrow reading: defaults at effort 5, one binary order per step away from 5, saturating at one unit below and at `2^64-1` above. E6 §5.6 requires effort to scale budgets but the parent gives no formula; this choice is deterministic and is the only place effort reaches C12.
- `est_bits` is zero: C12 does not invent a size estimate.

## 4. Evidence and test results

`engine/bin/c12_gate --root .` produces 77 rows, all `PASS`:

- per fixture (`C12-TEXT`, `C12-NESTED`, `C12-ALT`, `C12-PLANES`, `C12-RAMP`, `C12-RANDOM`, `C12-ZERO`, `C12-TRAP`):
  - independent re-verification of every candidate with a separately written Atom/Zero/Concat/Repeat expander;
  - independent naive-vector Re-Pair reference: the reference rule sequence is reproduced and every surviving rule is present at its computed source offset (nested rules remain shared structure in the containing fragment);
  - total order check;
  - zero dropped candidates on these fixtures;
  - deterministic fixture SHA-256 recorded in the log;
- desugaring: only `Empty/Atom/Zero/Concat/Repeat`, no structurally duplicate subterms;
- bit-plane success: `C12-ALT` attempts all 8 planes and lifts aligned rules to verified byte candidates;
- bit-plane discard: `C12-RAMP` records 137 discarded rules and the structural reason above, with zero bit-plane candidates;
- determinism: two runs and 1-vs-4 threads produce identical candidate fingerprints for every fixture;
- budgets: `grammar_rules=2`, `grammar_tokens=1`, and `candidates=4` stop cleanly; the cap returns `Limit` after all candidates are verified;
- errors: `Io` and `Invalid` cases;
- corrupted-candidate injection: a range shift and a length corruption are both rejected by the exposed `verify_candidate` predicate (E5-I1/E5-I12);
- family coverage: grammar families 0, 1, and 2 are all present in the candidate set;
- effort scaling and isolation rows.

Local results:

- `make -f Makefile.c12 c12-all`: warning-free under the required flags;
- `make -f Makefile.c12 c12-test`: 18/18 PASS;
- `make -f Makefile.c12 c12-test-san`: 18/18 PASS under ASan/UBSan; gate output byte-identical to the normal build;
- `make -f Makefile.c12 c12-determinism`: repeated 1-vs-4/two-run identity tests PASS;
- `make -f Makefile.c12 c12-isolation`: source scans and `nm` symbol checks PASS;
- `make -f Makefile.c12 c12-check`: full build + isolation + tests + manifest verification PASS;
- `c12_gate --verify`: manifest verifies; independent rerun into `/tmp` is byte-identical for TSV, log, and SHA256SUMS.

## 5. Spec readings and decisions

1. **R1 pair order** — token ids are the alphabet; rule ids follow creation order. This gives a deterministic lexicographic pair order without depending on hash tables.
2. **R2 token charging** — one unit per replacement symbol; the source tokens are not charged. A pass is pre-sized so a budget stop cannot half-apply a rule. The parent's `grammar_tokens` bound is a work bound, not an input-length charge.
3. **R3 candidate population** — candidates are the rule occurrences that survive in the final token sequence. Nested rules are not separate candidates; they remain shared DAG structure in the containing fragment. Emitting every nested occurrence would produce O(n log n) overlapping candidates and make the candidate cap, not the grammar, decide the output. The bounded phrase dictionary is the surviving rule set.
4. **R4 repetition** — exact minimal period (prefix function, including non-dividing `r`) becomes `Repeat(child, q, r)`; this preserves the structural coverage E5-G measures.
5. **R5 bit-plane lift** — only structurally aligned planes lift; everything else is discarded with a reason. This is the narrow reading of "admissible only when it desugars to byte-level … and expands exactly".
6. **R6 `est_bits`** — zero, because E5 forbids a size claim and C12 must not compare cost.
7. **`Result<T>`** — realised as `E5Result<T> = MeasureResult<T>` to obtain `Io` without touching the frozen E2 result.
8. **Effort** — deterministic binary scaling, defaults at 5, because E6 requires scaling but supplies no formula. Exactness and canonicality are independent of effort.

## 6. Limitations and handoff

- C12 covers grammar only. It does not implement transforms (C13), generators (C14), the global reference index (C15), or `discover()`. `discover()` remains E5's only public entry; C12 is exposed for gate isolation, as the prompt permits.
- C12's candidate population is the surviving final-sequence rule occurrences. C13/C14 may add candidates at other ranges; E5-G will measure coverage on the full `S-*` corpus with all four sources.
- The bit-plane lift handles the aligned case only. It does not claim a general bit-plane term, which is impossible in v2 without a new node.
- `grammar_rules`/`grammar_tokens` defaults are E5 §4.3 values at effort 5. C12 does not change the frozen E4 `Policy` layout; a future E5-wide budget ledger can be added without moving any C12 candidate, because all budget effects are confined to stop points and the candidate cap.
- Structural coverage is not claimed here: that is an E5-G measurement over the integrated candidate set, not a C12-only one.

---

## 7. C12-FIX — Non-zero segment offsets

### 7.1 Bug and root cause

`induce(Source&, const Segment&, ...)` previously worked only when `segment.begin == 0` because two offset conventions were mixed inside `engine/src/e5/e5_grammar.cpp`:

1. `induce_impl` read the segment slice at `source.read(segment.begin, ...)`, ran `repair(...)` on that `0`-based buffer, and copied the `0`-based `final_offsets[i]` directly into `Draft::begin` at both draft creation sites (byte-token families `0`/`2` and aligned bit-plane family `1`).
2. `verify_candidate(Source&, const Segment&, const Draft&, ...)` treated `draft.begin` as an **absolute** source offset: reading `source.read(BigInt(draft.begin), ...)`, streaming comparisons through `CompareSink(source, draft.begin, draft.length)`, and setting `candidate.where.begin = BigInt(draft.begin)` and `candidate.witness.a_begin = candidate.witness.b_begin = BigInt(draft.begin)`.

For any segment with `segment.begin > 0`, drafts were verified against `source[rel_offset, rel_offset + len)` instead of `source[segment.begin + rel_offset, ...)`. When prefix bytes differed from the segment bytes, valid candidates failed verification and were dropped; when prefix bytes happened to equal the segment bytes, verification passed and emitted a candidate whose `where` lay outside `[segment.begin, segment.end)`, violating E5-I1 and E5-I3.

### 7.2 Exact fix and files changed

Single-site offset translation (`R7`) in `engine/src/e5/e5_grammar.cpp`:

- Convert `segment.begin` once with `segment.begin.to_u64_checked()`, returning `MeasureCode::Limit` if it is not representable in `u64` (never truncating), and require `*length <= ~u64{0} - *segment_begin` (`MeasureCode::Limit` on `u64` wrap).
- Document `Draft::begin` explicitly as an **absolute byte offset** in `source`.
- Translate `Draft::begin = *segment_begin + final_offsets[i]` (with checked `u64` addition) at **both** draft creation sites: the byte-token pass (families `0` and `2`) and the aligned bit-plane lift (family `1`).
- Keep `verify_candidate`'s absolute-offset convention unchanged (no double shift), adding a defensive containment guard (`draft.length <= ~u64{0} - draft.begin` and `segment.begin <= where_begin <= where_end <= segment.end`) before reading or accepting a draft.
- Public `verify_candidate(Source&, const Candidate&)`, candidate families, ordering, budgets, stats, witnesses, and zero-based (`segment.begin == 0`) behaviour are unchanged.

Files changed:

| Path | Change |
|---|---|
| `engine/src/e5/e5_grammar.cpp` | Checked `segment.begin` conversion, single absolute-offset translation at byte-token and bit-plane draft creation sites, `Draft::begin` contract comment, containment guard in internal `verify_candidate` |
| `engine/tests/e5/e5_c12_grammar_test.cpp` | 5 new GoogleTests (23 total) covering distinct prefix, adversarial equal prefix, bit-plane aligned and discarded paths at non-zero begin, tiny budgets/caps and `> 2^64` `Limit` handling, and zero-based / C14 shift parity |
| `engine/src/e5/c12_gate.cpp` | Segment-containment verifier, offset-aware reference rule matcher, and append-only `C12-OFFSET` + `C12-OFFSET-ALT` gate rows (14 new rows; 91 total, all `PASS`) |
| `specs_and_reports/v2/gates/C12-GRAMMAR.tsv` | Regenerated by `c12_gate`: original 77 zero-based rows byte-identical, 14 `c12.offset.*` rows appended (91/91 `PASS`) |
| `specs_and_reports/v2/logs/C12-GRAMMAR.log` | Regenerated deterministic gate log (`rows_total=91 pass=91 blocked=0 fail=0`) |
| `specs_and_reports/v2/evidence/C12/SHA256SUMS` | Regenerated C12 manifest |
| `REPORT/E5/C12-GRAMMAR-REPORT.md` | Added §7 (`C12-FIX`) |

No C13, C14, E1, E2, or E4 file or evidence manifest was modified. No E3, E6, or E7 code is linked.

### 7.3 New unit tests and gate rows

Unit tests added in `engine/tests/e5/e5_c12_grammar_test.cpp` (23/23 `PASS` under `-O2` and ASan/UBSan):

1. `NonZeroSegmentDistinctPrefixProducesContainedExactCandidates` — unrelated prefix + structured payload + suffix (`segment = [4096, 12288)`): verifies non-empty candidates, families `0` and `2`, zero drops, total ordering, containment of `where` and `witness` inside `segment`, and independent byte-exact expansion.
2. `NonZeroSegmentAdversarialEqualPrefixNeverEscapesSegment` — prefix identical to the payload (both full duplicate and partial 512-byte prefix + noise): catches silent wrong-range emission and false drops; requires every candidate `where` and `witness` to stay inside `segment`.
3. `NonZeroSegmentBitPlaneAlignedAndDiscardedPathsStayContained` — exercises both aligned bit-plane lifting (family `1` on alternating bytes with an adversarial equal prefix at `[4096, 8192)`) and non-expressible bit-plane structural discard (`ramp` at `[4096, 8192)`), asserting strict segment containment and exact expansion.
4. `NonZeroSegmentBudgetsLimitsAndOverflowOffsetsBehaveCleanly` — verifies `grammar_rules = 2`, `grammar_tokens = 1`, `candidates = 3` (`MeasureCode::Limit` after full verification), empty non-zero segment `[4096, 4096)`, and `MeasureCode::Limit` when `segment.begin >= 2^64` or `segment.begin + length >= 2^64`.
5. `ZeroBasedControlAndC14ShiftRemainIdentical` — proves zero-based outputs are unchanged and that C14's zero-based view + `b_begin` shift produces candidate digests identical to direct non-zero `induce`.

Gate rows appended in `specs_and_reports/v2/gates/C12-GRAMMAR.tsv` (rows 78–91, all `PASS`):

- `C12-OFFSET` (`13312` bytes, `seg[4096,12288)`, `sha256=9c9008613352178fca22ca3cec69ea1bbb1d498315a4261355f867adcba99111`, adversarial 2048-byte equal prefix + 2048-byte splitmix prefix + 8192-byte structured payload + 1024-byte suffix):
  - `c12.offset.fixture`, `c12.offset.induce.ok`, `c12.offset.range_contained`, `c12.offset.verify.candidates`, `c12.offset.induce.reference` (naive Re-Pair reference at `4096 + offset` plus zero-based shift parity), `c12.offset.coverage.byte_families` (`0, 2`), `c12.offset.bitplane.discard` (`303` discarded rules with structural reason), `c12.offset.determinism.two_runs`, `c12.offset.determinism.threads` (`1 vs 4`), `c12.offset.budget.rules` (`rules=2`), `c12.offset.budget.tokens` (`tokens=1`), `c12.offset.budget.candidate_cap` (`candidates=2 -> Limit`).
- `C12-OFFSET-ALT` (`9216` bytes, `seg[4096,8192)`, `sha256=a9cddf795695efbc826a1adc7170d8b7162fb69c1170fceefd0175c443e470b9`, adversarial alternating prefix + splitmix prefix + 4096-byte aligned alternating segment + suffix):
  - `c12.offset.fixture`, `c12.offset.bitplane.success` (8 aligned planes lifted, families `0, 1, 2` verified inside `[4096, 8192)`, deterministic across 2 runs and `1 vs 4` threads).

### 7.4 C14 compatibility and E5-G handoff

- **C14 R9/R12 compatibility:** C14's `run_grammar_family()` constructs a zero-based `SpanSource` over the segment bytes and passes `Segment{0, length, ...}` to `induce`, then shifts `where` and `witness` by `b_begin`. Because `segment.begin == 0` produces byte-identical output before and after `C12-FIX`, C14's workaround remains 100% compatible with zero C14 edits (`make -f Makefile.c14 c14-check` passes unchanged).
- **E5-G readiness:** Callers such as `discover()` in E5-G may now pass real measured segments (`segment.begin >= 0`) directly to `induce` without needing a zero-based view wrapper.
- **Scope note:** C12-FIX is a component correctness fix only; **E5-G is not claimed** here.

### 7.5 Authoritative CI and PR

- **CI workflow:** `.github/workflows/e5-c12.yml` (`MARP E5 C12 GRAMMAR CI`) — implementation/evidence run **47182978725** (success, both jobs green) at commit `44fd8e6f2c39a7073941d7be7e9c583d24da256f`: https://github.com/nexuss0781/MARP/actions/runs/47182978725 (downstream `MARP E5 C13 TRANSFORM CI` run **47182978593** and `MARP E5 C14 GENERATE CI` run **47182978512** also green). The report-metadata commit recording this run and PR URL is validated by the follow-up `MARP E5 C12 GRAMMAR CI` run on PR #28, whose committed `C12-GRAMMAR.tsv`, `C12-GRAMMAR.log`, `SHA256SUMS`, and `C12-GRAMMAR-REPORT.md` match that run byte for byte.
- **Pull request:** https://github.com/nexuss0781/MARP/pull/28 (base: `h2-gates`, head: `arena/ecd575a2-marp`).

*End of C12 GRAMMAR report.*
