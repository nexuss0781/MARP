# C12 — GRAMMAR — Report

| Field | Value |
|---|---|
| **Work item** | C12 `GRAMMAR`, sub-component 1 of E5 `STRUCTURE` |
| **Branch** | `arena/c864b07c-marp` |
| **Base** | `f151e0cbf5aa039b71632446ee71030fc64d4a01` (`h2-gates`) |
| **Scope** | Byte-token and bit-plane Re-Pair induction, exact desugaring, verification, budget ledger, candidate ordering |
| **Status** | C12 complete: `.github/workflows/e5-c12.yml` is green on the implementation/evidence commit. E5-G is **not** claimed: C13, C14, C15 and the integrated gate remain. |
| **CI run** | `MARP E5 C12 GRAMMAR CI` run **46934319605** (success) at implementation commit `9be0e97bdd79fe92996589199b307a597a9931b0`: https://github.com/nexuss0781/MARP/actions/runs/46934319605. The report-only commit that follows is re-validated by the same workflow; its run is listed in the branch's Actions history. |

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

*End of C12 GRAMMAR report.*
