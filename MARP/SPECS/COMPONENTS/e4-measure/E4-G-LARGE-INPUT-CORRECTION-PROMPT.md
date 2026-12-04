# E4-G-LARGE-INPUT-CORRECTION — adaptive finest scale for 1–4 GiB inputs — End-to-End Prompt (Local-first, CI-validated)

**Work item:** E4-G-LARGE-INPUT-CORRECTION, a narrow correction to the merged **E4 MEASURE** code. It is not a new gate and not a new component. It removes the resource cap that prevents E4 from segmenting the E6-G fixtures, without changing any measured E4-G or E5-G result.

**Repository/workspace:** You have the full MARP project workspace. Work inside it.

**Base:** Start from the current **`h2-gates`** head (at least `511aaea`, which contains the merged E6-G prerequisite state and the corrected E5-G evidence). Create a new correction branch from `h2-gates` and open a **new** pull request against `h2-gates`. Do not branch from an older commit.

**Depends on (frozen/required):** E1, E2, E4-G PASS, E5-G PASS. E4 MUST NOT link E2–E7. E5 MUST NOT link E3/E6/E7.

**Language:** C++20 only. No Python. No third-party libraries beyond what the project already uses.

**Required outcome:** E4 returns a sound, deterministic segment tree for the declared E6-G fixture sizes (1 GiB, 4 GiB) with a bounded leaf count; all existing E4-G and E5-G evidence remains byte-identical (apart from source hashes in the manifests and correction notes); the new large-input rule is proven by harness-generated evidence; CI is green with committed evidence; a new PR is opened against `h2-gates`.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **This is a resource-bound correction, not a redesign.** Do not change the §4.5 boundary rule, the gear table, the probe definitions, the change-point thresholds, the E5 candidate algorithms, or any E4-G/E5-G measured value. Only the *finest scale the tree uses for large inputs* changes.

---

## 1. The defect (measured, confirmed)

E6-G §12.3 requires the pipeline to process `F02` (1 GiB zeros), `F04` (4 GiB periodic tile), and other 1 GiB fixtures. E4 is the first stage of that pipeline.

E4 §4.5's boundary rule is:

```
h = ((h << 1) + G[x[i]]) mod 2^64
cut when len >= min_chunk(T) and (h & mask(T)) == 0
```

`G[0] = 0`. On a zero run `h` stays `0`, so `(h & mask(T)) == 0` holds at every byte once `len >= min_chunk(T) = T/4`. For the finest scale `T = 64 B`, E4 therefore cuts every 16 bytes.

Measured with the frozen implementation (`boundaries_for_scale(source, 64)` over a zero source):

```
64 MiB:  code=Ok     count=4,194,305
65 MiB:  code=Limit
1024 MiB: code=Limit
```

`kMaxBoundaries = 1 << 22` (4,194,304) is exceeded above 64 MiB. A 1 GiB zero input implies ~67M finest-scale boundaries; a 4 GiB input implies ~268M. E4 returns `Limit` before E5 or E6 runs, so E6-G cannot execute its declared fixtures. E4-G and E5-G never exercised this path because their corpora are ≤20 MiB and ≤4 MiB.

This correction adds a deterministic **adaptive finest scale** for large inputs. It is a resource rule, not a change to what a boundary is.

---

## 2. Required rule

### 2.1 New format constants (E4 §4.4/§4.10)

Add to `include/mapr/e4/e4_segment.hpp` and the E4 spec:

```cpp
inline constexpr u64 kLargeInputThreshold = 64ull << 20;  // 64 MiB
inline constexpr u64 kMaxLeaves = 4096;                   // large-input leaf cap
```

`kMaxBoundaries` and `kMaxTreeNodes` stay exactly as they are.

### 2.2 Base level

For an input of length `L` and an effort whose active scales are `A` (ascending `kScales` indices):

1. If `L <= kLargeInputThreshold`, `base = 0` and every active scale is used, exactly as today.
2. Otherwise choose the smallest `k` in `A` such that all three bounds hold:

```
leaves(L, k)   = 4 * ceil(L / kScales[k])                 // min_chunk = T/4
boundaries(L,k)= leaves(L, k) + floor(L / 2048) + 18      // + change-point worst case
nodes(L, k)    = sum over j in A with j >= k of (leaves(L, j) + 2)

leaves(L, k)    <= kMaxLeaves
boundaries(L,k) <= kMaxBoundaries
nodes(L, k)     <= kMaxTreeNodes
```

3. If no `k` in `A` satisfies the bounds, return `Limit` (never a partial tree).
4. If the rule's `k` is coarser than the coarsest active scale, clamp to the coarsest active scale (the tree is then a single leaf covering `[0, L)`). This only matters at low effort; the E6 gate uses effort 5.

For effort 5 (`A = {0..10}`) the rule yields:

| `L` | base scale | leaves (worst case) |
|---|---|---|
| 64 MiB | 0 (threshold) | 4,194,304 (existing behaviour) |
| 65 MiB | 256 KiB (`k=6`) | 1,040 |
| 1 GiB | 1 MiB (`k=7`) | 4,096 |
| 4 GiB | 4 MiB (`k=8`) | 4,096 |

The exact values are derived from the inequalities above, not hard-coded per size. The gate records the derived base for each measured length.

### 2.3 Tree and leaf contract

- The tree is still built top-down from the coarsest active scale to `base`; `emit_subtree` already stops at the finest active index, so the minimal change is to build `Levels` from the filtered active set.
- `Segment::level` remains the **absolute** index into `kScales`; it is not renumbered. The root keeps `depth = 0`; leaves now carry `level = base`, which may be greater than 0.
- Update the `segment()` postcondition in the header and E4 §8: "the returned vector is the leaf level, `level = base(L)`" instead of "`level = 0`".
- `tree_is_sound()` must compare leaves against `levels.level_at(0)` (the finest active scale), not the literal `0`; the single-node case must accept `levels.level_at(0)`.
- `leaves_of()` must select the finest active level, not the literal `0`.
- Existing small-input trees (`L <= 64 MiB`) must remain byte-identical: same nodes, same `level = 0` leaves, same `tree_text()`.

### 2.4 Change points

E4 §4.5 says change points are inserted into `B_64` (level 0). When `base > 0`, level 0 is not active; the existing code already skips the change-point scan in that case. Keep that behaviour and document it: large inputs above `kLargeInputThreshold` use the adaptive base and therefore do not carry `B_64` change points. Do not add change points to a coarser scale; that would change §4.5.

### 2.5 Determinism

The base depends only on `L`, the active scale set, and the fixed constants. It must not depend on thread count, completion order, host, clock, environment, or the bytes. `segment()` and `segment_parallel()` must produce byte-identical trees and leaves for every fixture, including the new large ones.

---

## 3. Spec changes

Update `SPECS/COMPONENTS/e4-measure/SPECS.md`:

1. **§4.4/§4.10**: add `kLargeInputThreshold = 64 MiB` and `kMaxLeaves = 4096` as format constants of the measurement layer; state that they are resource bounds, not boundary-rule changes.
2. **§4.6**: add a subsection **"Base level for large inputs"** with the exact inequalities from §2.2. State that the boundary rule at every active scale is unchanged; only finer scales that cannot fit the caps are omitted. State that leaves carry `level = base(L)` and that `level` remains the absolute `kScales` index.
3. **§8**: update the `segment` postcondition to `level = base(L)` and note the `L <= kLargeInputThreshold` case is `base = 0`.
4. **§12**: note that the E4-G corpus is ≤20 MiB and exercises `base = 0` only; the correction's large-input log proves the rule at 1 GiB and the derived rule at 4 GiB; E6-G exercises the real 1–4 GiB fixtures.
5. **Traceability**: record the E6 integration defect and the measured `Limit` as the reason for the correction.

Update `SPECS/COMPONENTS/e6-select/SPECS.md` §4.1 with one sentence: the E4 tree may have leaves at `base(L) > 0` for large inputs, and E6 treats `Segment::level` as the absolute scale index; E6 must not assume leaves are level 0.

---

## 4. Implementation constraints

- Files you may change:
  - `include/mapr/e4/e4_segment.hpp`
  - `engine/src/e4/e4_segment.cpp`
  - `SPECS/COMPONENTS/e4-measure/SPECS.md`
  - `SPECS/COMPONENTS/e6-select/SPECS.md` (one note only)
  - `engine/Makefile.e4` (new large-input target only)
  - `.github/workflows/e4-gate.yml` (only if the new log must be added to the regenerate-and-diff/manifest steps)
  - `REPORT/E4/E4-GATE-REPORT.md` (correction section and source hashes)
  - `specs_and_reports/v2/evidence/E4/SHA256SUMS`
  - new `specs_and_reports/v2/logs/E4-G-large.log`
- Do **not** change `engine/src/e4/e4_provenance.cpp`, `e4_probe.cpp`, the gear table, `kMaxBoundaries`, `kMaxTreeNodes`, the E5 sources, the E5-G evidence, the E4-G corpus, or any E4-G measured row.
- No E2/E3/E5/E6/E7 linkage in the E4 library or the E4 gate.
- Strict build: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`.
- Run `make -f Makefile.e4 e4-check`, the isolation target, the sanitizer target if present, and the deterministic 1-vs-4 comparisons.
- No build artifacts committed.

---

## 5. Evidence and regeneration

### 5.1 Existing gates must not move

Because every E4-G and E5-G fixture is ≤20 MiB, the new path is not taken. Re-run both gates and require:

- `specs_and_reports/v2/gates/E4-G.tsv`, `logs/E4-G.log`, `corpus/E4/corpus.tsv`, `corpus/E4/segments.tsv`, `corpus/E4/observations.tsv` are byte-identical to the pre-correction files;
- `specs_and_reports/v2/gates/E5-G.tsv`, `logs/E5-G.log`, `logs/E5-G-verify.log`, `corpus/E5/*.tsv` are byte-identical to the pre-correction files;
- only the source hashes in `specs_and_reports/v2/evidence/E4/SHA256SUMS` (and any source-hash line in the E4 report) change.

If any measured row changes, stop: the correction is not behaviour-preserving for small inputs and must be redesigned.

### 5.2 New large-input evidence

Add a deterministic target, e.g. `make -f Makefile.e4 e4-large-check`, that:

1. Builds a zero `Source` of exactly **1 GiB** in memory-free streaming form (no 1 GiB allocation).
2. Runs `provenance` and `segment` at `threads = 1` and `threads = 4`.
3. Requires:
   - both `segment` calls return `Ok`;
   - the two trees and leaf vectors are byte-identical (`tree_text` and boundary/leaf rendering);
   - the leaves partition `[0, L)` exactly;
   - `leaves.size() <= kMaxLeaves`;
   - every leaf's `level == base(1 GiB) == 7` (1 MiB);
   - the boundary set at the base scale still satisfies the §4.5 rule (re-scan and compare, or check monotonicity plus the recorded rule);
   - a pure `base(L)` row for `L = 4 GiB` derives `k = 8` (4 MiB) from the inequalities, without materialising 4 GiB.
4. Writes `specs_and_reports/v2/logs/E4-G-large.log` with one deterministic line per check and a final `result=PASS` line. No timestamps, absolute paths, host names, or thread-schedule data.

The log must be generated by the harness/target, committed, and checked by CI (regenerate and `diff`). Add it to the E4 manifest and, if the workflow enumerates evidence files, to the workflow's diff list.

Keep the E4-G gate condition and its existing evidence unchanged. The new log is a correction proof, not a replacement for E4-G.

### 5.3 Report

Add a **"Large-input correction"** section to `REPORT/E4/E4-GATE-REPORT.md`:

- the measured defect (the 64 MiB / 65 MiB / 1 GiB probe output above);
- the exact rule and constants;
- the derived base table for 65 MiB, 1 GiB, and 4 GiB;
- the statement that E4-G and E5-G evidence is byte-identical, with the new source hashes;
- the new log path and the CI run that validates it;
- the note that E6-G is the consumer that exercises the real 1–4 GiB fixtures.

Do not claim E6-G is green; this correction only removes its E4 blocker.

---

## 6. Acceptance checklist

- [ ] `base(L) = 0` for `L <= 64 MiB`; every existing E4-G/E5-G row, corpus, log, and tree is byte-identical.
- [ ] `base(1 GiB) = 7` (1 MiB) and `base(4 GiB) = 8` (4 MiB) under effort 5, derived from the inequalities.
- [ ] `segment()` on 1 GiB zeros returns `Ok`, ≤4096 leaves, exact partition, identical at 1 and 4 threads.
- [ ] Leaves carry the absolute `level = base`, not a renumbered 0; `tree_is_sound` and `leaves_of` use the finest active level.
- [ ] Change points remain tied to `B_64`; large inputs with `base > 0` skip them, as documented.
- [ ] Low-effort clamping (no active scale at or above `base`) returns a single-leaf tree, not a crash or `Limit`.
- [ ] `E4-G-large.log` is harness-generated, deterministic, committed, and CI-regenerated byte-identically.
- [ ] E4-G and E5-G manifests verify; earlier evidence manifests still verify; strict build, isolation, sanitizers pass.
- [ ] E4 spec and the one-line E6 spec note are updated; the report records the defect, rule, and non-regression proof.
- [ ] No E5/E6 implementation changes; no E3/E6/E7 linkage; no wire/selection/`klass`/MAU code.
- [ ] New PR opened against `h2-gates`; URL and authoritative green CI run recorded.

---

## 7. Open the correction pull request (mandatory)

Create a new branch from the current `h2-gates` head and open a new pull request
against `h2-gates`:

```bash
gh auth switch --user nexuss0781

git fetch origin h2-gates
git checkout -b "e4-large-input-fix" origin/h2-gates

# ... implement, regenerate evidence, run the gates locally ...

git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "E4: adaptive finest scale for 1-4 GiB inputs (E6-G unblock)" \
  --body-file REPORT/E4/E4-GATE-REPORT.md
```

Rules:

- Base MUST be `h2-gates`, never `master`.
- The PR body must link the **new authoritative green CI run ID and URL** and state that the committed evidence/logs/manifest/report match that run.
- The PR must state that E4-G and E5-G measured evidence is byte-identical apart from source hashes, and that the correction only adds the large-input rule and its proof.
- Do not self-merge. Leave the PR open for review.
- Record the PR URL and the CI run in `REPORT/E4/E4-GATE-REPORT.md` and your final message.

**Work until the rule, the large-input log, the byte-identical E4-G/E5-G evidence, green CI, and the new PR against `h2-gates` exist — or a genuine blocker is proven and documented.**

---

## 8. Known unrelated CI flake (do not fix here)

The C10 and C13 workflows have a pre-existing SIGPIPE/`pipefail` race (`cut -f1 "$TSV" | grep -qx` and `nm -C ... | sort | head -40`). The same commit passes the duplicate push/PR run. Do not change C10/C13 in this correction. If either flakes, rerun that job and record it as a known flake, not an E4 failure.
