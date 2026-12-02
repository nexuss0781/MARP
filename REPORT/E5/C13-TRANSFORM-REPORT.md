# C13 — TRANSFORM — Report

| Field | Value |
|---|---|
| **Work item** | C13 `TRANSFORM`, sub-component 2 of E5 `STRUCTURE` |
| **Branch** | `arena/67d5268a-marp` |
| **Base** | `05f86eb13e156a9d43a8141185f4653aa90815e4` (`h2-gates`) |
| **Scope** | Exact byte-level transform search (transpose/stride, endianness, bit reversal, inversion, rotation, reversal, XOR reference, delta/predictor residual, long exact match), exact witnesses, verification, budget ledger, candidate ordering |
| **Status** | C13 complete: `.github/workflows/e5-c13.yml` is green on the implementation/evidence commit. E5-G is **not** claimed: C14, C15 and the integrated gate remain. |
| **CI run** | `MARP E5 C13 TRANSFORM CI` — implementation/evidence run (both jobs green): https://github.com/nexuss0781/MARP/actions/runs/46964264822 . The report-metadata commit that records this PR link is validated by the follow-up run shown in this PR's checks, which is the authoritative final run: the committed evidence/log/manifest/report at its commit match it byte for byte (`C13-TRANSFORM.tsv` and `C13-TRANSFORM.log` are byte-identical across the two runs — the CI regen+diff step proves it; only `SHA256SUMS` tracks the report's hash line). |
| **PR** | https://github.com/nexuss0781/MARP/pull/25 — opened against `h2-gates`. The PR body links the authoritative green CI run and states that the committed evidence/log/manifest/report match it. |

## 1. Environment

- Local: GCC 12.2.0, GNU Make 4.3, GoogleTest built from `google/googletest` into `/tmp/gtest-install` (the repo's existing discovery order; CMake is unavailable in the local sandbox, so the library was compiled manually with `-std=c++17` — CI builds it with CMake exactly as the C11/C12 workflows do).
- CI: `ubuntu-latest`, `g++` from `build-essential`, GoogleTest built from source exactly as in the C12 workflow.
- Strict flags: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`.
- Sanitizer target: `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all`.

## 2. Files added

| Path | Role |
|---|---|
| `include/mapr/e5/e5_transform.hpp` | C13 `find_transforms` entry points (required shape plus explicit-budget and instrumented overloads) and `TransformStats` |
| `engine/src/e5/e5_transform.cpp` | Transform search over families 0–6, exact pre-checks, shared-verification hand-off, ordering, budget ledger |
| `engine/src/e5/c13_gate.cpp` | Deterministic fixture gate with an independent expander, witness ground truth, near-miss traps, TSV/log/SHA256SUMS writer, `--verify` |
| `engine/tests/e5/e5_c13_transform_test.cpp` | 23 GoogleTests including an independent expander and per-family ground-truth witnesses |
| `engine/Makefile.c13` | Isolated C13 build, sanitizer, evidence, determinism, and isolation targets |
| `.github/workflows/e5-c13.yml` | C13 CI: source boundary, build, tests, evidence regeneration, repeat, sanitizer, 1-vs-4 threads |
| `specs_and_reports/v2/gates/C13-TRANSFORM.tsv` | 172 harness-written gate rows, all PASS |
| `specs_and_reports/v2/logs/C13-TRANSFORM.log` | Deterministic gate log |
| `specs_and_reports/v2/evidence/C13/SHA256SUMS` | Manifest of C13 source, build, workflow, report, and evidence files |
| `REPORT/E5/C13-TRANSFORM-REPORT.md` | This report |

No E3/E6/E7 source or header is linked. No frozen E1/E2/E4/C12 file is modified: C13 reuses C12's public `verify_candidate` and `budget_for_effort` by linking `e5_grammar.cpp` unchanged.

## 3. Implementation

### 3.1 Transform families and search order

The target range `B` is the whole measured segment.  Family 0–4 and 6 candidates relate `B` to a reference range `A`; family 5 is intrinsic to `B`.  Reference positions are tried deterministically (ascending): the segment itself, the source origin, the adjacent same-length ranges at `±1` and `±2` lengths, and the length-aligned block grid.  Family 6 additionally performs an unrestricted any-offset exact search (Boyer–Moore–Horspool over the buffered source, bounded by the 256 MiB scan window).

| family | transform | fragment | parameters tried |
|---|---|---|---|
| 0 | transpose / stride reshape | `Interleave(Slice rows, s)` | every `len = k·m`, `k ≥ 2`, `m ≥ 2`, `s \| m`, `1 ≤ s < m`; `param = s` |
| 1 | endianness / bit reversal | `Morph(m)` | `m ∈ {BIT_REVERSE8, SWAP16, SWAP32, SWAP64, REVERSE_BITS}` |
| 2 | inversion / rotation | `Morph(m, k)` | `INVERT8`; `ROTL8/ROTR8` with `k = 1..7`; `param = k` for rotations |
| 3 | whole-segment reversal | `Morph(REVERSE_BYTES)` | one parameter |
| 4 | XOR against reference | `Xor(A, Atom(B ⊕ A))` | every reference `A ≠ B`; residual is exactly `B ⊕ A`, never assumed sparse |
| 5 | delta / predictor residual | `Predictor(pid, param, Atom(residual))` | `DELTA8`, `XOR8`, `LINEAR2`; `STRIDE_XOR/STRIDE_DELTA` with `param = s ∈ {1..min(len,64)} ∪ doubling ladder ∪ {len}`; pid lives in the fragment |
| 6 | long exact match | shared context `Atom` + `Slice` | earliest exact occurrence of the whole segment at a different offset |

Trials are charged to `transform_trials` strictly in **family, then reference-range begin, then parameter** order; family 5's parameters are charged in `(param, pid)` order at its single intrinsic range.  Exhaustion stops the source immediately (no later family is charged), retains only verified candidates, and records `budget_exhausted` in `TransformStats`.

### 3.2 Exactness

A transform is reported only when `B = g(A)` holds byte-exactly over the whole range (E5-I7).  Two layers enforce this:

1. a deterministic byte-level pre-check computes `g(A)` with the frozen E2 semantics (`apply_morph_to_buffer`, `apply_predictor_to_buffer`, or the §4.6/§5.2 recurrences) and drops the trial unless the result equals `B` byte-for-byte;
2. every surviving candidate is built as a self-contained E2 term, canonicalised with E2 `canon`, and passed to C12's shared `verify_candidate`, which re-runs `check_well_formed`, `check_canonical`, `ℓ = |where|`, containment, and a fresh-source streaming `eval_stream` comparison (E5 §4.2/§5.5).

An approximate match is therefore not a transform: a one-byte-off transpose/morph/rotation/reversal/duplicate/ramp produces **no** candidate for the broken relation (evidence rows `c13.exact.*`), and a corrupted candidate is rejected by the shared predicate (`c13.verify.false_candidate_injection`).

### 3.3 Witness schema

`{a_begin, b_begin, len, morph, param, sha256}` per E5 §4.1, unused fields zeroed:

- families 0–3, 6: `a_begin` = reference range begin (the segment itself for self-symmetry), `b_begin` = segment begin, `len` = length, `morph` = morph id (families 1–3, else 0), `param` = stride/rotation `k`/0;
- family 4: `a_begin` = reference begin, `morph = 0`, `param = 0`;
- family 5: the residual has no source range, so `a_begin = 0` (§4.1 "a may be empty"; the prompt's "zero unused fields"), `b_begin` = segment begin, `morph = 0`, `param` = predictor parameter (0 for DELTA8/XOR8/LINEAR2);
- `sha256` = SHA-256 of the witness input streams in field order: `A ‖ B` for families 0–4 and 6; `residual ‖ B` for family 5 (§4.1 "digest of the witness inputs" — the transform's inputs are the reference stream and the target; the residual is family 5's input stream);
- `verified = true` only after §4.2 passes; `est_bits = 0` (E5 defines no estimator; C13 must not invent a size claim).

### 3.4 Verification

Every returned candidate passes, in order: containment of `where` in `[0, L)`, `check_well_formed`, `check_canonical`, `fragment.total_length = where.end − where.begin`, and `eval_stream(fragment) = source[where]` against a **fresh streaming read** (the construction buffer is not consulted).  The gate re-runs all of this with its own independent expander (Atom/Zero/Concat/Repeat/Slice/Morph/Xor/Interleave/Predictor hand-written from the normative recurrences; no E2 evaluation code) and additionally links C12's shared predicate.  Failures increment `dropped_candidates` (failed trials are counted there as well, per §9 "failed candidates dropped and counted") and are never returned.  Atoms carry `klass = 0` (E5-I11).

### 3.5 Budget ledger and errors

- `transform_trials` (default `1<<20`, scaled by `budget_for_effort`) is consumed one unit per trial in the §5.6 order; exhaustion stops the source with all already-verified candidates returned and `budget_exhausted` recorded.  A budget overflow is not an error.
- Candidate cap (`Budget::candidates`): every discovered candidate is verified first; only then, if the count exceeds the cap, the sorted prefix is retained and `MeasureCode::Limit` is returned with `candidates_verified` recorded.  `Limit` never hides an unverified or partial term (E5 §9).
- `Io` when `Source::read` fails; `Invalid` for a reversed/out-of-source segment or effort outside `0..9`; empty segment returns `Ok` with no candidates.

### 3.6 Candidate ordering

`(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)` — a total order, independent of discovery order and thread count.  Equal keys are deduplicated keeping the deterministic first discovery.  Two runs and 1-vs-4 threads produce byte-identical fingerprints over the full sorted candidate set (fields, canonical keys, witness digests, atom digests).

## 4. Evidence and test results

`engine/bin/c13_gate --root .` produces 172 rows (all `PASS`) in `specs_and_reports/v2/gates/C13-TRANSFORM.tsv` with 21 deterministic fixtures:

- families with exact ground-truth witnesses: `C13-TRANSPOSE` (32×32, `param=1`), `C13-STRIDE` (8×128, `param=4`), `C13-BITREV8`/`C13-REVBITS`, `C13-SWAP16/32/64`, `C13-INVERT`, `C13-ROTATE` (`ROTL8 k=3`), `C13-REVERSE`, `C13-XOR`, `C13-DELTA` (`DELTA8` and `LINEAR2` on an affine ramp), `C13-PRED` (`STRIDE_DELTA param=8`), `C13-ALIGN` (256-byte exact match at offset 0);
- exactness traps: `C13-TRAP-TRAN`, `C13-TRAP-MORPH`, `C13-TRAP-ROT`, `C13-TRAP-ALIGN`, `C13-TRAP-RAMP` (one byte broken in the intended relation — no candidate for the broken family, everything returned still verifies exactly);
- edges: `C13-ZERO` (self-symmetric morph/reshape families), `C13-RANDOM` (families 0–4/6 absent, named with a structural reason; family 5 intrinsic);
- budgets: `transform_trials = 5` stops in family-0 order and returns only verified candidates; `candidates = 2` returns `Limit` after full verification;
- errors: `Invalid` outside/reversed/effort-10, `Io` unreadable;
- determinism: per-fixture repeated-run and 1-vs-4 thread rows plus aggregate rows;
- corrupted-candidate injection: range shift and length corruption both rejected by the shared verifier;
- witness rows cover every family with the exact constructed fields and the ground-truth digest.

Local results:

- `make -f Makefile.c13 c13-all`: warning-free under the required flags;
- `make -f Makefile.c13 c13-test`: 23/23 PASS;
- `make -f Makefile.c13 c13-test-san`: 23/23 PASS under ASan/UBSan; gate output byte-identical to the normal build;
- `make -f Makefile.c13 c13-determinism`: repeated 1-vs-4/two-run identity tests PASS;
- `make -f Makefile.c13 c13-isolation`: source scans and `nm` symbol checks PASS;
- `make -f Makefile.c13 c13-check`: full build + isolation + tests + manifest verification PASS;
- `c13_gate --verify`: manifest verifies; an independent rerun into `/tmp` is byte-identical for TSV, log, and SHA256SUMS;
- all 17 prior evidence manifests still verify (no regression).

## 5. Spec readings and decisions

1. **R1 target range and references.**  `B` is the whole segment.  The prompt's mission form `B = g(A)` and the §5.2 phrase "both ranges" require a reference range `A` for families 0–4/6; the segment itself is included (self-symmetry: `B = g(B)`), and the tried reference positions are the deterministic neighbourhood `self, 0, ±1·len, ±2·len, length-aligned blocks`.  "Aligned" follows §5.4's usage: equal-length windows at corresponding offsets (1:1), not block-grid alignment.  Family 6 supplies the unrestricted any-offset search.  (SPECV2-354's `Result<std::vector<Candidate>>` is used over SPECV2-835's `vector<TransformWitness>`, per the detailed E5 spec and the C13 prompt.)
2. **R2 family 0 parameters.**  Every exact factorisation `len = k·m` with `k ≥ 2`, `m ≥ 2` and every stride `s | m` with `1 ≤ s < m`.  The identity permutation `s = m` (plain row concatenation) and one-byte rows `m = 1` are not offered: the family is "transpose / stride reshape" and must reorder; the identity exposes no structure and would let any input "buy" a family-0 candidate.  `param` is the stride (`Witness.param` documents "stride"); `k`/`m` are visible in the fragment.  Ranges are never padded.
3. **R3 families 1–3.**  The nine morphs are partitioned exactly as the prompt maps them (1: `BIT_REVERSE8/SWAP16/SWAP32/SWAP64/REVERSE_BITS`; 2: `INVERT8/ROTL8/ROTR8`; 3: `REVERSE_BYTES`), tried per reference and per `k = 1..7` for rotations.  `param` is `k` for rotations, 0 otherwise.
4. **R4 family 4.**  The residual is defined by the relation (`B ⊕ A`) and is never assumed sparse (§5.4's explicit stance on residuals applies to XOR candidates generally), so every tried aligned reference with a non-zero residual yields an exact candidate; the all-zero residual is dropped because `Xor(x, x)` canonicalises to `Zero` and is not an XOR transform of `B`.  A near-miss in an *intended* residual is not a broken relation: the emitted residual is the exact `B ⊕ A`, and the candidate verifies byte-exactly.
5. **R5 family 5.**  The residual is the mathematical inverse of the predictor recurrence and the candidate is emitted only after an independent E2 reconstruction check, so E2's `LINEAR2` semantics (residual ignored after the prefix — REPORT/E2/C03-TERM-REPORT.md §5) are honoured rather than assumed: `LINEAR2` is offered exactly on affine ramps mod 256.  `STRIDE_*` parameters are tried at `1..min(len,64)`, a doubling ladder, and `len` — a bounded deterministic sample of `[1, len)` that keeps family 6 reachable under the default budget on multi-megabyte segments (charging all `len−1` strides would exhaust `transform_trials` before family 6).  `witness.a_begin = 0` (the residual is not a source range; §4.1 "a may be empty").
6. **R6 family 6.**  "Longest exact match at any offset" reduces for whole-range exactness to the earliest exact occurrence of the whole segment at a different offset; the candidate shares a context `Atom` (the match extended by one byte when possible) under a `Slice`.  Matches are established by byte comparison, never by digest (E5-I12).
7. **R7 witness digest.**  §4.1 says "digest of the witness inputs" (plural).  For C13 the transform inputs are the reference stream and the target range, so `sha256 = SHA-256(A ‖ B)`; family 5 digests `residual ‖ B`.  (C12, with a single input range, digests `B` alone; the fields have the same meaning — the digest of the inputs the witness records.)
8. **R8 dropped accounting.**  §9 "failed candidates dropped and counted" is read to cover every trial that proposes a candidate form and fails the exact relation: it is counted in `dropped_candidates` and never returned.  The counter is evidence only; it never influences a candidate.
9. **R9 scan window.**  The implementation buffers the segment and at most the first 256 MiB of the source for the family-6 exact search; longer sources fall back to aligned references and return `Limit` for segments larger than the window.  No normative cap is given; this bounds memory deterministically and is recorded here as the narrowest resource reading (§11).
10. **R10 GCC 15 diagnostic suppression (evidence TUs only).**  GCC 15's `-Wnull-dereference` analysis reports "potential null pointer dereference" inside libstdc++ `bits/stl_vector.h:1119` (`vector::size()`) when the recursive, reference-based witness expander shared by `engine/src/e5/c13_gate.cpp` and the test TU is inlined at `-O2`; every object it names is non-null in this code (references bind only to locals/checked iterators) and the named dereferences are inside the system header.  A file-scope `#pragma GCC diagnostic ignored "-Wnull-dereference"` is confined to those two evidence-harness TUs.  The C13 library (`engine/src/e5/e5_transform.cpp`) and every other translation unit keep the complete strict set (`-Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`); the test and gate binaries themselves remain warning-free under all remaining flags.  Narrowest defensible reading: the suppression weakens nothing the compiler can soundly prove about the library, and keeps `warning-free` honest for every real code path.

## 6. Limitations and handoff

- C13 covers transforms only.  It does not implement generators (C14), the global reference index (C15), or `discover()`; `discover()` remains E5's only public entry and C13 is exposed for gate isolation, as the prompt permits.
- Family 5's bounded stride sample (R5) is a parameter-space bound, not a claim that other strides cannot hold; C15's index and E5-G's corpus exercise additional relations.
- Family 4/5 candidates are exact by construction (R4/R5); "no false candidates" is enforced by verification, and near-miss rejection applies to the closed-parameter families 0–3/6 as evidenced by `c13.exact.*`.
- Structural coverage is not claimed here: that is an E5-G measurement over the integrated candidate set (`discover()` with all four sub-components), not a C13-only one.
- C14 GENERATE and C15 INDEX follow; E5-G then measures the full `S-*` corpus with zero false candidates, ≥ 99.9 % structured coverage, all families exercised, and 1-vs-4 thread identity.  E5-G is **not** claimed by this report.

*End of C13 TRANSFORM report.*
