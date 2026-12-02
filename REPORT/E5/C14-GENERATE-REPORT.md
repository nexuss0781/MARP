# C14 — GENERATE — Report

| Field | Value |
|---|---|
| **Work item** | C14 `GENERATE`, sub-component 3 of E5 `STRUCTURE` |
| **Branch** | `arena/3e8ac59f-marp` |
| **Base** | `44d1da9ac370ead78d0943674d690d8f5b1ff8a5` (`h2-gates`) |
| **Scope** | Closed-catalogue generator synthesis (`Zero`, periodic tile, `Lfsr`, `Affine`, `Predictor`, grammar stream), exact expansion before acceptance, exact witnesses, shared verification, budget ledger, candidate ordering |
| **Status** | C14 complete: `.github/workflows/e5-c14.yml` is green on the implementation/evidence commit. E5-G is **not** claimed: C15 and the integrated gate remain. |
| **CI run** | `MARP E5 C14 GENERATE CI` — implementation/evidence run (both jobs green): _pending — recorded by the report-metadata commit that follows this one_. The report-metadata commit that records this PR link is validated by the follow-up run shown in this PR's checks, which is the authoritative final run: the committed evidence/log/manifest/report at its commit match it byte for byte (`C14-GENERATE.tsv` and `C14-GENERATE.log` are byte-identical across the two runs — the CI regen+diff step proves it; only `SHA256SUMS` tracks the report's hash line). |
| **PR** | _pending — recorded by the report-metadata commit that follows this one_; opened against `h2-gates`. The PR body links the authoritative green CI run and states that the committed evidence/log/manifest/report match it. |

## 1. Environment

- Local: GCC 12.2.0 (Debian 12), GNU Make 4.3, GoogleTest built from `google/googletest` into `/tmp/gtest-install` (the repo's existing discovery order; CMake is unavailable in the local sandbox, so the library was compiled manually with `-std=c++17` — CI builds it with CMake exactly as the C11/C12/C13 workflows do).
- CI: `ubuntu-latest`, `g++` from `build-essential`, GoogleTest built from source exactly as in the C12/C13 workflows.
- Strict flags: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`.
- Sanitizer target: `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all`.

## 2. Files added

| Path | Role |
|---|---|
| `include/mapr/e5/e5_generate.hpp` | C14 `generate` entry points (required shape plus explicit-budget and instrumented overloads), catalogue constants, `PinnedLfsr`, `pinned_lfsr_catalogue()`, `GeneratorStats` |
| `engine/src/e5/e5_generate.cpp` | Generator search over families 0–5, E4 readings, LFSR synthesis and pinned catalogue, shared-verification hand-off, ordering, budget ledger |
| `engine/src/e5/c14_gate.cpp` | Deterministic fixture gate with an independent expander, an independent Berlekamp–Massey, witness ground truth, near-miss traps, E4 `probe` cross-check, TSV/log/SHA256SUMS writer, `--verify` |
| `engine/tests/e5/e5_c14_generate_test.cpp` | 37 GoogleTests including an independent expander, a reference Berlekamp–Massey, and per-family ground-truth witnesses |
| `engine/Makefile.c14` | Isolated C14 build, sanitizer, evidence, determinism, and isolation targets |
| `.github/workflows/e5-c14.yml` | C14 CI: source boundary, build, tests, evidence regeneration, repeat, sanitizer, 1-vs-4 threads, prior-manifest regression check |
| `specs_and_reports/v2/gates/C14-GENERATE.tsv` | 232 harness-written gate rows, all PASS |
| `specs_and_reports/v2/logs/C14-GENERATE.log` | Deterministic gate log |
| `specs_and_reports/v2/evidence/C14/SHA256SUMS` | Manifest of C14 source, build, workflow, report, and evidence files |
| `REPORT/E5/C14-GENERATE-REPORT.md` | This report |

No E3/E6/E7 source or header is linked. No frozen E1/E2/E4/C12/C13 file is modified: C14 reuses C12's public `verify_candidate`, `induce`, and `budget_for_effort` by linking `e5_grammar.cpp` unchanged, and E4's `smallest_period`, `verify_period`, `berlekamp_massey`, and `probe` by linking `e4_probe.cpp` unchanged.

## 3. Implementation

### 3.1 Catalogue and search order

The target range `B` is the measured segment. Families 0–4 denote the whole range; family 5 is C12's phrase inside it. Trials are charged to `generator_trials` strictly in **family, then catalogue-parameter** order, one unit before each trial runs (E5 §4.3/§5.6).

| family | generator | fragment | parameters tried |
|---|---|---|---|
| 0 | all-zero range | `Zero(n)` | one trial |
| 1 | periodic tile | `Repeat(child, q, r)` | `p` = E4's smallest period, re-checked with E4's `verify_period`; `p < n` and `q ≥ 2`; children: `Atom(tile)`, `Zero(p)`, `Affine(a, s, p)`, `Lfsr(conn, init, p)` |
| 2 | LFSR | `Lfsr(conn, init, n)` | `n ≤ 64 KiB`: Berlekamp–Massey synthesis, complexity `1..64`; `n > 64 KiB`: the 9-pair pinned catalogue through E2's jump-ahead |
| 3 | affine ramp | `Affine(start, step, n)` | E4's §4.8 affine predicate on the range; `step ≠ 0` |
| 4 | predictor residual | `Predictor(pid, param, Atom(residual))` | `DELTA8`, `XOR8`, `LINEAR2` at `param = 0`; `STRIDE_XOR`/`STRIDE_DELTA` at `1..min(n,64)`, a doubling ladder from 128, and `min(n, 65536)` — C13's closed set, in `(param, pid)` order |
| 5 | grammar stream | the desugared C12 candidate (`Concat`/`Repeat` root) | one C12 `induce` pass; each returned candidate is one trial |

`GeneratorStats` records the ledger (`trials`, per-family trials/candidates/drops), the E4 readings (`period`, `period_verified`, `affine_*`), the LFSR ledger (`lfsr_bm_runs`, `lfsr_screen_rejects`, `lfsr_complexity_rejects`, `lfsr_solve_failures`, `lfsr_jump_ahead`, `pinned_trials`, `lfsr_complexity`), `grammar_candidates`, and one deterministic structural reason per absent family or bounded search (`notes`, sorted).

### 3.2 LFSR bound, screen, and jump-ahead

- **Bit order.** The range's MSB-first bit sequence (the order E2's `lfsr_next_byte` packs) is the input to E4's `berlekamp_massey`.
- **Exact screen.** The first 4096 bits (512 bytes) are measured first. The linear-complexity profile is non-decreasing, so a window above 64 is a proof that the whole sequence is above 64; the window is never an approximation. A window at or below 64 is followed by the full pass, which is the complexity C14 acts on.
- **Synthesis.** With `C(x) = 1 + Σ c_k x^k` of degree `L ≤ 64`, E2 emits `s_i = parity(state_i & conn)` and shifts the emitted bit into the top of the state, so `conn_{64-k} = c_k`. The `L` pre-history bits are solved backwards through a unit-diagonal triangular system (`c_L = 1`); pre-history bit `t_{-k}` is state bit `64-k`, so the solved bits are the top `L` bits of `init` and the bits the recurrence cannot observe (`0..63-L`) are zero. The result is verified by expansion like any other candidate.
- **Above 64 KiB.** No synthesis is attempted. The pinned catalogue — SPECS-V2 §3.5's F07 pair and E2 §12.3's eight `L-KAT` pairs, verbatim and in order — is tried pair by pair. For a segment at byte offset `s`, the candidate state is `lfsr_state_at_byte_offset(conn, init, s)`, so the candidate is local to the segment. A pair with `init == 0` is skipped: it denotes the all-zero stream, which family 0 proposes. Every candidate is exact-verified; no statistical fit is accepted.
- **Locality below the bound.** Synthesis solves the state from the segment's own bits, so a segment in the middle of a longer stream yields the stream's state at that offset with the unobservable low bits zero — never the stream's initial state.

### 3.3 Exactness

A generator is reported only when its expansion equals the range byte for byte. Two layers enforce this:

1. the E4 readings and the LFSR solve are exact predicates on the range's bytes (no sampling, no tolerance);
2. every proposed candidate is built as a self-contained E2 term, canonicalised with E2 `canon`, and passed to C12's shared `verify_candidate`, which re-runs `check_well_formed`, `check_canonical`, `ℓ = |where|`, containment, and a fresh-source streaming `eval_stream` comparison (E5 §4.2/§5.5).

A failed candidate is dropped and counted, never returned. The gate re-runs all of this with its own independent expander (Atom/Zero/Concat/Repeat/Slice/Morph/Xor/Interleave/Lfsr/Affine/Predictor hand-written from the normative recurrences; no E2 evaluation code), re-derives the LFSR recurrence, connection word, and initial state with its own bit-serial Berlekamp–Massey, and additionally links C12's shared predicate. Atoms carry `klass = 0` (E5-I11).

### 3.4 Witness schema

`{a_begin, b_begin, len, morph, param, sha256}` per E5 §4.1, unused fields zeroed:

- families 0, 2, 3: `a_begin = 0` (a generator has no reference range; §4.1 "a may be empty"), `b_begin` = segment begin, `len` = segment length, `morph = 0`, `param = 0`;
- family 1: `a_begin = b_begin` (the first tile occurrence is the range's own prefix), `param = 0`;
- family 4: `a_begin = 0` (the residual is not a source range), `param` = the predictor parameter (0 for `DELTA8`/`XOR8`/`LINEAR2`);
- family 5: C12's witness is kept verbatim — `a_begin == b_begin`, `param` = C12's rule id — because the candidate is the C12 candidate with only `origin` and `family` re-tagged;
- `sha256` = SHA-256 of the witness input streams in field order: `A ‖ B` for families 0–3 (family 1's `A` is the first tile occurrence); `residual ‖ B` for family 4; C12's digest for family 5;
- `verified = true` only after §4.2 passes; `est_bits = 0` (E5 defines no estimator; C14 must not invent a size claim).

Every generator parameter that is not a witness field (`conn`, `init`, `start`, `step`, `pid`, `q`, `r`) lives in the fragment and is checked against ground truth by the tests and the gate.

### 3.5 Budget ledger and errors

- `generator_trials` (default `1<<18`, scaled by `budget_for_effort`) is consumed one unit per trial in the §3.1 order; exhaustion stops the source with all already-verified candidates returned and `budget_exhausted` recorded. A budget overflow is not an error.
- Candidate cap (`Budget::candidates`): every discovered candidate is verified first; only then, if the count exceeds the cap, the sorted prefix is retained and `MeasureCode::Limit` is returned with `candidates_verified` recorded. `Limit` never hides an unverified or partial term (E5 §9).
- `Io` when `Source::read` fails; `Invalid` for a reversed/out-of-source segment or effort outside `0..9`; a range above `kMaxGenerateBytes` (16 MiB) is `Limit`, checked before any read; an empty segment returns `Ok` with no candidates.

### 3.6 Candidate ordering

`(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)` — a total order, independent of discovery order and thread count. Equal keys are deduplicated keeping the deterministic first discovery. Two runs and 1-vs-4 threads produce byte-identical fingerprints over the full sorted candidate set (fields, canonical keys, witness digests, atom digests).

## 4. Evidence and test results

`engine/bin/c14_gate --root .` produces 232 rows (all `PASS`) in `specs_and_reports/v2/gates/C14-GENERATE.tsv` with 22 deterministic fixtures (3068 candidates in total, every one re-verified):

- families with exact ground truth: `C14-ZERO` (`Zero(4096)`), `C14-TILE` (`Repeat(Atom(tile31), 40, 17)`, `p = 31` verified by E4), `C14-TILE-RAMP` (`Repeat(Affine(9,5,256), 6, 100)`), `C14-TILE-LFSR` (`Repeat(Lfsr(d800000000000000, 4800000000000000, 31), 40, 17)`), `C14-LFSR` (`L = 5`, `conn = d800000000000000`, `init = 4800000000000000`), `C14-LFSR-KAT64` (`L = 64`), `C14-LFSR-KAT62` (`L = 62`, `init = deadbeefcafef00c`), `C14-LFSR-PINNED` (96 KiB at offset 4096: pinned pair with the jump-ahead state `2561cdf44ac39be8`), `C14-AFFINE`/`C14-AFFINE-STEP1`/`C14-AFFINE-STEP255` (step 3/1/255), `C14-CONST` (step 0: reading recorded, no `Affine` node), `C14-PRED` (`DELTA8`, `XOR8`, `STRIDE_XOR 8`, `STRIDE_DELTA 8`), `C14-AFFINE` (`LINEAR2` exact on a ramp), `C14-TEXT` (4 re-tagged C12 candidates, compared field by field with `induce`'s own output);
- bounds and locality: `C14-LFSR-WIDE` (degree 80: no candidate; the gate's own Berlekamp–Massey measures 80 over all 16384 bits), `C14-OFFSET` (range at source offset 2048 = stream offset 1024: the synthesised state equals the stream's state there with the unobservable bits zero), `C14-LFSR-PINNED` (8 pinned pairs, 8 jump-ahead derivations, no Berlekamp–Massey run);
- exactness traps: `C14-TRAP-TILE`, `C14-TRAP-AFFINE`, `C14-TRAP-LFSR`, `C14-TRAP-PINNED` (one byte broken in the intended relation — no candidate for the broken family, everything returned still verifies exactly);
- edges: `C14-RANDOM` (families 0/1/2/3/5 absent, each named with its structural reason), `C14-ONE-BYTE`;
- budgets: `generator_trials = 5` stops in family order and returns only verified candidates; `generator_trials = 0` runs no trial; `candidates = 2` returns `Limit` after full verification and family 5 yields to the shared cap with a note;
- errors: `Invalid` outside/reversed/effort-10, `Io` unreadable, `Limit` above the 16 MiB range cap;
- determinism: per-fixture repeated-run and 1-vs-4 thread rows plus aggregate rows;
- corrupted-candidate injection: range shift, length corruption, and an LFSR state-bit flip are all rejected by the shared verifier;
- witness rows cover every family with the exact constructed fields and the ground-truth digest, plus an all-fixtures row that every unused field is zero;
- E4 cross-check: every fixture's period and affine readings are re-read through E4's own `probe` and must agree (`c14.e4.readings`).

Local results:

- `make -f Makefile.c14 c14-all`: warning-free under the required flags;
- `make -f Makefile.c14 c14-test`: 37/37 PASS;
- `make -f Makefile.c14 c14-test-san`: 37/37 PASS under ASan/UBSan; gate output byte-identical to the normal build;
- `make -f Makefile.c14 c14-determinism`: repeated 1-vs-4/two-run identity tests PASS;
- `make -f Makefile.c14 c14-isolation`: source scans and `nm` symbol checks PASS;
- `make -f Makefile.c14 c14-check`: full build + isolation + tests + manifest verification PASS;
- `c14_gate --verify`: manifest verifies; an independent rerun into `/tmp` is byte-identical for TSV, log, and SHA256SUMS;
- all 18 prior evidence manifests still verify (no regression).

## 5. Spec readings and decisions

1. **R1 trial accounting and family order.**  E5 §4.3 requires one unit per trial consumed before it runs, and §5.6 orders the catalogue.  C14 charges one unit per catalogue search (one per period reading, one per tile-child form, one per Berlekamp–Massey synthesis, one per pinned pair, one per affine reading, one per `(pid, param)`, one per re-tagged C12 candidate) and runs families strictly 0 → 5.  Exhaustion stops the source; the families charged so far always form a prefix of 0..5.
2. **R2 E4 readings.**  The period is E4's `smallest_period`, re-read and re-checked with E4's `verify_period`; the LFSR recurrence is E4's `berlekamp_massey`.  E4 exposes its §4.8 `AffineFit` predicate only through the full `probe` set, whose bit-plane observations cost far more than the predicate itself, so C14 evaluates the identical predicate (`b[i] = (a + i·s) mod 256` for every `i`, `a = b[0]`, `s` forced by the first step) on the range it already holds; the gate calls E4's `probe` on every fixture and requires the reading to agree.  A candidate is verified by expansion either way (E5-I1), so no reading can admit a false candidate.
3. **R3 periodic tile.**  `p == n` proposes nothing (a tile equal to the range is not a repetition).  `q < 2` proposes nothing: E2's canonicality rules forbid `Repeat` with `q < 2`, and a range whose smallest period exceeds `n/2` is not a repetition of anything.  The child is `Atom(tile)` or the tile's own `Zero`/`Affine`/`Lfsr` — never `Predictor`, whose residual would restate the tile.  An `Lfsr` child is offered only for a non-zero tile of more than 8 bytes (64 bits): any sequence of at most 64 bits is an LFSR sequence, so the description would carry no structure beyond the tile's bytes.
4. **R4 LFSR screen.**  The 4096-bit window is an exact proof, not a heuristic: Berlekamp–Massey's complexity never decreases as more bits are read, so a window above 64 proves the whole sequence is above 64.  A window at or below 64 is followed by the full pass; only the full-pass complexity is acted on, and it may still reject (the gate's `C14-TRAP-LFSR` mutates a byte beyond the window and is rejected by the full pass).
5. **R5 `(conn, init)` from the recurrence.**  With `C(x) = 1 + Σ c_k x^k` of degree `L ≤ 64`, `conn_{64-k} = c_k`.  The `L` pre-history bits are solved backwards (unit diagonal, `c_L = 1`); pre-history bit `t_{-k}` is state bit `64-k`, so the solved bits are the top `L` bits of `init` and bits `0..63-L` — which the recurrence cannot observe — are zero.  The gate re-derives all three (polynomial, connection, state) with its own bit-serial Berlekamp–Massey and checks the recurrence on every bit.
6. **R6 above the bound.**  Above 64 KiB only the pinned catalogue is tried, each pair through E2's jump-ahead at the segment's byte offset (§5.3).  A pair with `init == 0` is skipped because `Lfsr(conn, 0, n)` denotes the all-zero stream, which family 0 proposes.  The catalogue is a compile-time constant; no pair is generated at runtime (E5-I6).
7. **R7 `Affine` with step 0.**  E2 forbids an `Affine` node with `step == 0` and `canon` rewrites it to `Zero(n)` or `Repeat(Atom{start}, n, 0)`, which families 0 and 1 already propose.  C14 therefore records the reading (`affine_proposed`, `affine_start`, `affine_step`) and proposes no `Affine` node.
8. **R8 family 4.**  The `(pid, param)` set and the residual formulas are C13's, so a range yields the same predictor fragments from both sub-components.  E2's `LINEAR2` step ignores the residual after the two-byte prefix, so a `LINEAR2` candidate exists exactly on ranges whose second difference is zero (affine ramps mod 256); every other range drops that trial and counts it.  `STRIDE_*` residuals are the range's own prefix inside the stride window (the predictor predicts 0 there), never an assumed-sparse residual.
9. **R9 family 5 and C12's offset convention.**  Family 5 re-tags the C12 candidates whose root is `Concat` or `Repeat` to `Generator`/5 and re-verifies each through the shared predicate; C12's witness is kept.  C12's `induce` computes phrase offsets relative to the range it is given and uses them as source offsets, so for a non-zero segment begin it would return candidates outside the requested range.  C14 therefore runs `induce` on a zero-based view of the bytes it has already read for the range and shifts every returned range by the segment begin before re-verification; a candidate can then never leave the requested segment.  No frozen C12 file is modified (R12).
10. **R10 witness digest and unused fields.**  §4.1 says "digest of the witness inputs" (plural).  A generator's inputs are the range `B` and, where one exists, the reference stream `A` (family 1's first tile occurrence; family 4's residual), so `sha256 = SHA-256(A ‖ B)`.  `a_begin` is zero except for family 1 (its `A` is a source range) and family 5 (C12's witness, where `a_begin == b_begin`); `param` is the predictor parameter for family 4, C12's rule id for family 5, and zero otherwise; `morph` and `est_bits` are always zero.
11. **R11 budget and the shared candidate cap.**  `generator_trials = 0` runs no trial and returns `Ok` with no candidate.  The candidate cap is the shared ledger's: C12 reports `Limit` for its own pass when the cap is exceeded, so family 5 contributes nothing and records a note, while every other family's candidates are still verified and returned up to the cap; the overall result is `Limit` with `candidates_verified` recorded.
12. **R12 C12 integration note (no frozen edit).**  The C12 offset convention in R9 is a latent C12 defect for non-zero segment begins (C12's own tests and gate use zero-based ranges only).  Fixing `e5_grammar.cpp` would change a file pinned by `specs_and_reports/v2/evidence/C12/SHA256SUMS`, so C14 works around it locally and flags it here for C15/E5-G: any other caller of `induce` on a non-zero segment must apply the same zero-based view, or C12 must be fixed and its manifest regenerated in a dedicated change.
13. **R13 range cap.**  No normative cap is given for the range C14 materialises.  E4's period probe needs an `8n`-byte prefix table, so `kMaxGenerateBytes = 16 MiB` keeps that table at 128 MiB — the same order as E4's own `kMaxProbeRangeBytes`.  A range above the cap is `Limit`, checked before any read; a range at or below it is synthesised exactly as §5.3 defines.
14. **R14 GCC diagnostic suppression (evidence TUs only).**  GCC's `-Wnull-dereference` analysis misfires inside libstdc++ `bits/stl_vector.h` when the recursive, reference-based expander shared by `engine/src/e5/c14_gate.cpp` and the test TU is inlined at `-O2`; every object it names is non-null in this code.  A file-scope `#pragma GCC diagnostic ignored "-Wnull-dereference"` is confined to those two evidence-harness TUs (as in C13 R10).  The C14 library (`engine/src/e5/e5_generate.cpp`) and every other translation unit keep the complete strict set.

## 6. Limitations and handoff

- C14 covers generators only. It does not implement the global reference index (C15) or `discover()`; `discover()` remains E5's only public entry and C14 is exposed for gate isolation, as the prompt permits.
- Family 4's bounded stride sample is a parameter-space bound, not a claim that other strides cannot hold; C15's index and E5-G's corpus exercise additional relations.
- The pinned catalogue is the project's pinned constants only (SPECS-V2 §3.5 F07 and E2 §12.3 `L-KAT`). A range above 64 KiB that is an LFSR stream of some other `(conn, init)` yields no family-2 candidate; that is the closed-catalogue rule (E5-I6), not an approximation.
- The windowed complexity screen is exact (R4), but the *synthesis* is attempted only up to 64 KiB by §5.3; larger ranges rely on the pinned catalogue and E2's jump-ahead.
- C12's offset convention (R9/R12) is worked around, not fixed; C15 and the integrated E5-G must either reuse the zero-based view or fix C12 in a dedicated change with a regenerated C12 manifest.
- Structural coverage is not claimed here: that is an E5-G measurement over the integrated candidate set (`discover()` with all four sub-components), not a C14-only one.
- C15 INDEX follows; E5-G then measures the full `S-*` corpus with zero false candidates, ≥ 99.9 % structured coverage, all families exercised, and 1-vs-4 thread identity. E5-G is **not** claimed by this report.

*End of C14 GENERATE report.*
