# C11 `PROBE` — Implementation Report (E4 MEASURE)

**Scope:** C11 `PROBE`, sub-component 3 of 3 of E4 `MEASURE` (MARP v2). This
report claims **C11 only**. The integrated **E4-G** gate is **not** claimed and
is not affected by this work. E4-G is not claimed complete by this document.

**Sources:** `SPECS/COMPONENTS/e4-measure/SPECS.md` (MARP2-E4) §4.2, §4.5.1,
§4.7, §4.8, §4.9, §4.10, §5.2, §5.3, §5.4, §6, §8, §9, §11, §12.5;
`SPECS/SPECS-V2.md` §6.2 (M1); `SPECS/COMPONENTS-V2.md` §6 C11 and the project
code table in its §2; `MARP/SPECS/COMPONENTS/e4-measure/C11-PROBE-PROMPT.md`.

---

## 1. Environment, base, branch, CI

| Field | Value |
|---|---|
| Repository | `nexuss0781/MARP` |
| Branch | `arena/9a4f135d-marp` |
| Base commit | `be6ecd6c8677be477e348b4560efd277e61196c8` (`h2-gates` HEAD at branch time) |
| Local toolchain | `g++ (Debian 12.2.0-14+deb12u1) 12.2.0`, GNU Make 4.3 |
| CI toolchain | `ubuntu-latest`, **GCC 15.2.0** from `build-essential`, GNU Make 4.4.1, GoogleTest built from source at CI time |
| Build flags | `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2 -O2` |
| Sanitizer flags | same warnings, `-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all` |
| Locally observed gate result | `rows=70714 pass=70714 blocked=0 fail=0` — `RESULT: PASS` |
| Locally observed unit tests | 48/48 GoogleTest cases pass (plain and ASan+UBSan builds) |
| CI workflow | `.github/workflows/e4-c11.yml` — `MARP E4 C11 PROBE CI` |

The authoritative CI run on this branch is `MARP E4 C11 PROBE CI`:

* run **[46607252377](https://github.com/nexuss0781/MARP/actions/runs/46607252377)**
  at commit `cf941eb` — `success`, both jobs (`C11 independence and E4 authority
  boundary (source level)`, `C11 build, tests, sanitizers, evidence`).
* The thirteen pre-existing workflows are green at the same commit, including
  `MARP E4 C10 SEGMENT CI` and `MARP E4 C09 PROVENANCE CI`, which are the
  regression checks for the one additive C10 edit of §2.

The claim is mechanically checkable rather than only a pasted ID: the workflow
diffs the committed TSV, log, corpus table and manifest against a freshly
generated set and fails on any byte of difference (§4.5), and it re-runs the gate
under ASan+UBSan and requires that run to reproduce the same four files. A report
that disagreed with the code could not have a green run at all.

The first six CI attempts failed and each failure was a real defect in this
work, not a flake; they are listed in §4.7 because they are part of the
evidence that the gate checks what it claims to.

---

## 2. Files added or changed

| Path | Role |
|---|---|
| `include/mapr/e4/e4_probe.hpp` | New. C11 surface: `ProbeKind`, `Observation`, `same_observation`, the §4.8/§4.9 constants, `probe()`, `probe_with_evidence()`, `probe_changepoint()`, `probe_all()`, `verify_period()`, `smallest_period()`, `BmResult`, `berlekamp_massey()`, `bit_complexity()`, `bit_complexity_digest()`, `RunStats`, `run_stats()`, `observation_text()`, `sample_offsets_text()`, `observations_digest()`. |
| `engine/src/e4/e4_probe.cpp` | New. The twelve probes, the streaming range reader, the 128-bit fixed-point kernels, Berlekamp–Massey, the §4.9 sampling windows, and the §5.4 merge. |
| `engine/tests/e4/e4_c11_probe_test.cpp` | New. 48 GoogleTest cases in 17 suites (§3.9), with independent references for every kind. |
| `engine/src/e4/c11_gate.cpp` | New. The evidence harness (`engine/bin/c11_gate`) with fourteen separately written references. |
| `engine/Makefile.c11` | New. Isolated build: E1 + C09 + C10 + C11, sanitizer targets, and the `c11-isolation` scans. |
| `.github/workflows/e4-c11.yml` | New. Isolated workflow: independence, build, tests, determinism, evidence regeneration, schema validation, sanitizers, no-regression. |
| `specs_and_reports/v2/gates/C11-PROBE.tsv` | New. 70 714 evidence rows, all `PASS`. |
| `specs_and_reports/v2/logs/C11-PROBE.log` | New. Fixed banner + 95 deterministic log lines + 56 check summaries. |
| `specs_and_reports/v2/corpus/E4/observations.tsv` | New. §12.5 corpus table: 710 rows, one per whole-window observation plus every `ChangePoint` observation. |
| `specs_and_reports/v2/evidence/C11/SHA256SUMS` | New. Manifest of the header, the implementation, the two C10 files it consumes, the TSV, the log and the corpus table. |
| `include/mapr/e4/e4_segment.hpp` | **Changed, additively:** `ChangeEvidence` and `change_point_evidence()`. See §5 reading 1. |
| `engine/src/e4/e4_segment.cpp` | **Changed, additively:** the implementation of the same accessor. |
| `specs_and_reports/v2/gates/C10-SEGMENT.tsv`, `specs_and_reports/v2/evidence/C10/SHA256SUMS` | **Regenerated.** The two C10 files are pinned by their own manifest and by C11's, and five `c10.isolation.*` rows carry the C10 source hash as their `input_sha256`. Regenerated from the unchanged `c10_gate`; the diff is exactly those five hash cells, the C10 log is byte-identical, and CI rebuilds and re-runs C10 at this commit. |
| `REPORT/E4/C11-PROBE-REPORT.md` | This report. |
| `LEDGER.md` | One appended section recording the C11 outcome. |

### Linkage: what C11 is built from

| Linked | Why |
|---|---|
| `engine/src/e1_bigint.cpp` | `Observation::period` and `Segment::begin/end` are exact `BigInt`. |
| `engine/src/e1_sha256.cpp` | The `BitComplexity` digest is a SHA-256 prefix (§4.8). |
| `engine/src/e1_gear.cpp` | Transitive: C09's `Source` and `provenance`. |
| `engine/src/e4/e4_provenance.cpp` | C09: `Source`, `Policy`, `MeasureCode`, `provenance`. |
| `engine/src/e4/e4_segment.cpp` | C10: `Segment`, the §4.2 fixed-point kernels, and the §4.5.1 evidence tuple that `ChangePoint` consumes. |

Not linked: E2, E3, E5, E6, E7, any Stage 1/2 engine object (`container`,
`encoder`, `decoder`, `bitio`, `dag`, `math_core`, `dedup_index`,
`thread_pool`, …), `harness/**`, `marp::oracle`. `c11-isolation` and the
workflow's `nm` check both enforce this; `nm -C obj/c11/e4/e4_probe.o` contains
only C11's own symbols.

### No regressions

* No frozen header or source changed (`include/mapr/e1_*`, `include/mapr/e2/**`,
  `include/mapr/e3/**`, `engine/src/e1_*.cpp`, `engine/src/e2/**`,
  `engine/src/e3/**`, `engine/src/e4/e4_provenance.cpp`, `harness/**`).
* The only cross-component edit is the additive §4.5.1 tuple in C10. The
  workflow asserts that **no line was removed** from the two C10 files, that
  `e4_measure.hpp` is untouched, and that C10 rebuilds, passes its 24 tests and
  gates green at this commit.
* All 15 evidence manifests verify (`sha256sum -c`), asserted from the tree so a
  later component is covered automatically.

---

## 3. The probe: implementation details

### 3.1 Surface

```cpp
namespace marp::v2 {

enum class ProbeKind : u8 {
    H0 = 0, H1 = 1, H2 = 2, Runs = 3, Period = 4, Repeat16 = 5,
    Skew = 6, BitComplexity = 7, AffineFit = 8, QuadraticFit = 9,
    Stride = 10, ChangePoint = 11,
};
inline constexpr u32 kProbeKindCount = 12u;

struct Observation {
    Segment where{};
    ProbeKind kind = ProbeKind::H0;
    u64 value = 0;
    u64 aux = 0;
    BigInt period{};                     // only Period
    std::array<u8, 32> digest{};         // only BitComplexity
    bool verified = false;
    bool sampled = false;
    u32 sample_count = 0;
    u32 param = 0;                       // Skew plane, BitComplexity plane, window bytes
};

MeasureResult<std::vector<Observation>> probe(Source&, const Segment&, const Policy&);
MeasureResult<std::vector<Observation>> probe_with_evidence(
    Source&, const Segment&, const Policy&, std::span<const ChangeEvidence>);
MeasureResult<ChangePointRecord> probe_changepoint(Source&, const Segment&, const Policy&);
MeasureResult<std::vector<Observation>> probe_all(
    Source&, std::span<const Segment>, const Policy&, u32 threads = 1);
MeasureResult<bool> verify_period(Source&, const Observation&);
u64 smallest_period(std::span<const u8>);
BmResult berlekamp_massey(std::span<const u8> bits);
MeasureResult<BmResult> bit_complexity(Source&, const Segment&, u32 plane);
std::array<u8, 32> bit_complexity_digest(std::span<const u64> polynomial);
RunStats run_stats(std::span<const u8>);
}
```

`probe_kind_ordinal(k) == static_cast<u32>(k)`, so the enum's declared order *is*
the §5.4 merge order. A `static_assert` in the tests pins that.

### 3.2 Fixed point

Everything is integer. The one non-obvious kernel is `ilog2_q24(u64)`:

```
msb    = floor(log2 x)
m      = (x << 31) >> msb            // 31-bit mantissa in [2^31, 2^32)
f      = 0
repeat 24 times:
    m  <- (m*m) >> 31                // squaring in __int128, then rescale
    f  <- (f << 1) | (m >= 2^32)
    m  <- m >> (m >= 2^32)
return (msb << 24) + f               // Q24.24
```

24 iterations give the 24 fraction bits exactly, with no `std::log2`, no
`powf`, no `double`. Every divisor in the code is a count of bytes or pairs, so
`H`, `Skew`, `Repeat16` density and `Stride` are all one final floor division of
an exact 128-bit numerator. Warnings `-Wconversion -Wdouble-promotion` are on,
and the isolation scan rejects the literals and headers that would let floating
point back in.

### 3.3 Range reading and locality

`RangeReader` opens `[begin, end)` by validating it against `source.size()` and
then reading in 64 KiB blocks **through `Source::read`**. `Source` is C09's
interface; there is no other path to a byte. That is what makes E4-I2 checkable:
a probe that touched a byte outside `where` would be an out-of-range read of the
very API the gate fuzzes, and the ASan run would abort on it rather than quietly
produce a different number.

`RangeReader` also enforces §9 `Limit`: a range above 128 MiB returns
`Limit` without allocating.

### 3.4 The twelve kinds

| Kind | `value` | `aux` | `param` | Notes |
|---|---|---|---|---|
| `H0` | `H0_q24` | bytes measured | 0 | 256-bin exact counts, `H0 = (n·ilog2 n − Σ c·ilog2 c) / n`. Empty range → 0/0. |
| `H1` | order-1 conditional entropy | 0 | 0 | `(Σ context n·ilog2 n − Σ pair n·ilog2 n) / (n−1)`; `n < 2` → 0. |
| `H2` | order-2 conditional entropy | 0 | 0 exact, window bytes sampled | Exact to 2 MiB; above it, §4.9 sampling. |
| `Runs` | number of maximal runs | longest run | 0 | `aux` is the longest run, so a single run reports `1/N`. |
| `Period` | 0 | 0 | 0 | `period` carries the smallest `p` with `b[i] = b[i−p]`; `verified` is set only after a full byte check. |
| `Repeat16` | density Q24 | match count | 0 or window bytes | Exact to 2 MiB; sampled above. |
| `Skew` | ones fraction Q24 | bytes measured | plane 0–7 | Eight observations, one per plane. |
| `BitComplexity` | `L` | 0 | plane 0–7 | Eight observations; `digest` = SHA-256 of the polynomial. |
| `AffineFit` | 1 iff exact | `a \| step<<8` | 0 | `b[i] = (a + (i mod 256)·step) mod 256`. |
| `QuadraticFit` | 1 iff exact | constant 2nd difference | 0 | `d2` in `aux`; fewer than 3 bytes cannot fit. |
| `Stride` | `H(s)` or `H0` | chosen `s`, 0 = none | 0 | §4.8 R3, §3.5. |
| `ChangePoint` | 1 iff the tuple is verified | `b` | 0 | Only on a segment whose `begin` is an inserted change point; consumed from C10 (§3.6). |

A whole-range probe emits 25 observations at the default effort (10 kinds, with
`Skew` × 8 and `BitComplexity` × 8), plus `ChangePoint` when it applies. The
evidence records `count=25` for 29 fixtures.

### 3.5 §4.8 `Stride`: the reading that decides R3

§4.8 defines `Stride` as "the best of {2,3,4,8,16,32,64,256,4096} by *conditional
entropy of the byte at stride `s`* when it lowers `H0` by at least 0.5 bit".
The header's reading R3, and therefore the implementation, is the
column-conditional conditional entropy:

```
n = end − begin,  m = floor(n/s),  m >= 2 required
H(s) = floor( ( Σ_{j,a} n_{j,a}·ilog2(n_{j,a})
              − Σ_{j,a,b} n_{j,a,b}·ilog2(n_{j,a,b}) ) / (s·(m−1)) )
where  n_{j,a}   = |{ k < m−1 : b[j + k·s]         = a }|
       n_{j,a,b} = |{ k < m−1 : b[j + k·s] = a, b[j + (k+1)·s] = b }|
```

i.e. `H(b[i] | b[i−s], i mod s)`, the *conditional* entropy given both the
strided predecessor and the column. Every context term is larger than every term
it contains, so `H(s) >= 0` always — which the discarded reading (pair counts
keyed without the column) could not guarantee. A constant column contributes 0,
so `i mod 4` over 4096 bytes reports `aux=2, value=0` (both `s=2` and `s=4` reach
0, and the tie goes to the smaller stride), and a 3-byte range reports
`aux=0` because no candidate has `m >= 2`.

The reference in the gate reproduces the same formula with **dense** tables
(`s·65536` pairs, `s·256` contexts) built from scratch, and the test suite
reproduces it with `std::map`. Both independent data structures agree with the
library's sparse `unordered_map` on every fixture and every stride in the set.

### 3.6 `ChangePoint`: consuming C10's tuple, not recomputing §4.5

E4-I13 (as amended) says the change-point authority is C10's §4.5.1 evidence
tuple and that C11 must not recompute §4.5 and must not inspect bytes outside
`E`. The implementation therefore:

1. adds `ChangeEvidence` and `change_point_evidence(Source&)` to C10 — the tuple
   `{b, begin, end, delta_h0_q24, delta_zero_frac_q24, verified, window, hop,
   dedup_window, cap}` — as a *pure accessor* over code that already existed;
2. fetches it **once per entry point**, not per segment, and shares it read-only
   across workers (E4-I12);
3. copies `value = verified ? 1 : 0`, `aux = b`, `verified` straight from the
   tuple, with `where` the segment whose `begin == b`;
4. never reads a byte to produce the observation.

`probe_with_evidence` exists so a caller that already holds the tuple can pass it
in; `probe` fetches it when some leaf begins on the §4.5 grid
(`begin >= W`, `(begin − W) mod hop == 0`), which is provably the only place a
change point can be inserted, so an off-grid probe costs no evidence scan.

The locality contract for this kind is E4-I13, not E4-I7: mutating a byte inside
`E` may change the deltas, and if it does, it may change `verified`; mutating a
byte outside `E` must leave both the tuple and the observation identical. Both
are tested and both are evidence rows (`c11.locality.changepoint_outside_E`,
and the pairwise `c11.changepoint.observation` rows).

### 3.7 §4.9 sampling

`H2` and `Repeat16` are **exact at or below 2 MiB** (`kExactMaxBytes`). Above it,
`kSampleWindows = 16` windows of `kSampleWindowBytes = 64 KiB` are taken at

```
offset(j) = floor( j · (N − 65536) / 15 ),  j = 0..15
```

which is integer arithmetic only and pins window 0 at the start and window 15 at
the end. The recorded `param` is the window size (65536) and `sample_count` is 16;
`sampled` is set. The sampled `H2` is the conditional entropy of the
**aggregated** counts over all sixteen windows with denominator
`16·(65536−2)` — not a mean of per-window entropies, which would be a different
statistic. The sampled `Repeat16` is the density over the aggregated match counts.

The exact/sampled boundary is itself an evidence row: `sample-exact-2MiB` (exact,
`sampled=0`, `sample_count=0`) and `sample-windows-2MiB+4096` (sampled,
`sample_count=16`, `param=65536`, with the sixteen offsets checked against the
recorded `sample=` field), and `c11.coverage.h2_paths` /
`c11.coverage.repeat16_paths` require both.

### 3.8 Berlekamp–Massey and the `BitComplexity` digest

`berlekamp_massey` is the GF(2) BM recurrence over the plane's bit sequence,
word-parallel: the sequence is stored reversed and zero-padded so that the 64
coefficients of one polynomial word pair with one aligned 64-bit field, and the
discrepancy becomes a `popcount` of an AND. Cost is `O(n·L/64)` word operations —
the same exact algorithm, 64 bits at a time, no division and no modulus.

The reported `L` is the **smallest degree for which some polynomial generates the
whole sequence**. The returned candidate frequently has degree `< L` (trailing
zero coefficients); that is correct, and the gate verifies the *number* by two
independent routes rather than by assuming `C_L = 1`:

* the defining recurrence `Σ_{j=0..L} C_j·s[i−j] = 0` for every `i >= L`,
  evaluated word-parallel over the whole range (a full check, not a sample); and
* on ranges `<= 16 KiB`, a textbook `std::vector<int>` BM that must agree on `L`
  *and* on every coefficient.

The test suite additionally checks `L` against a brute-force GF(2) rank
computation (`min L such that the linear system for c_1..c_L is consistent`) on
short sequences, which is minimality from first principles.

`digest` is SHA-256 over the polynomial's little-endian 64-bit words with
trailing zero words stripped, so the zero polynomial (`L = 0`, all-zero plane)
renders as the hash of the empty string and every polynomial has exactly one
digest.

### 3.9 Determinism, threads, and merge order

`probe_segment` is a pure function of `(bytes in where, param, effort, tuple)`.
`probe_all` fans the leaves out over `threads` workers with a single atomic job
counter; each job writes its own slot, and the merge is a serial ordered
concatenation followed by `merge_observations`, which sorts by
**`where.begin`, then `ProbeKind` ordinal, then `param`** (§5.4). The worker
count therefore chooses *which leaf a worker measures* and never *what a
measurement is* (E4-I3), and the first error returned is the one at the lowest
slot index.

`merge_observations` uses `std::stable_sort` with that exact comparator, so equal
keys keep their insertion order and the output is byte-identical across worker
counts, runs and hosts. Evidence: `c11.determinism.workers` (1 vs 4 workers,
digest equality) and `c11.determinism.merge_order` on four segmented fixtures;
tests `C11Merge.*` over 1/2/3/4/8 workers.

### 3.10 Errors

| Condition | Code |
|---|---|
| segment outside the input, or `begin > end` | `Invalid` |
| range above 128 MiB, or above `kMaxProbeRangeBytes` | `Limit` |
| effort outside 0..9 | `Invalid` |
| `Skew`/`BitComplexity` plane above 7 | `Invalid` |
| `verify_period` on a non-`Period` observation | `Invalid` |
| `verify_period` with a period of 0, or `> length` | `Invalid` |
| `probe_all` with a leaf set that is not an exact partition | `Invalid` |
| `probe_changepoint` on a segment whose `begin` is not a change point | `Invalid` |
| a short read from the source | `Io` |

No field is ever left at "whatever was there": every `Observation` is
value-initialised, and a field a kind does not use is zero. The evidence asserts
this per observation (`c11.fields.unused_zero`) and reports one row per field to
prove each is set by *some* kind (`c11.fields.present`, 10 rows, plus
`c11.fields.coverage`).

### 3.11 Deterministic fixtures, no file I/O in the library

Every fixture is a pure function of pinned constants (`splitmix64` streams,
tiling of a 1024-byte block, ramps, counters, an 8-bit LFSR, and a 1 MiB
zeros/random/zeros/counter mix). Nothing is read from disk by the library or by
the gate, so no name, extension or path can reach a value, and the gate runs
identically on any host. `c11.names.independent` re-probes one fixture under five
labels and requires one digest; the isolation scan rejects every file, clock,
locale and randomness facility.

### 3.12 Effort

§4.10 is a **budget, never an exactness knob**:

| effort | planes | strides | heavy probes | kinds emitted |
|---|---|---|---|---|
| 0–2 | 2 (planes 0,1) | {2,4,8} | off | 11 |
| 3–9 | 8 | full set of 9 | on | 25 |
| 10–255 | — | — | — | `Invalid` |

The evidence checks the kind count at efforts 0, 2, 3, 5 and 9
(`c11.effort.budget`), and that the values a lower effort does report are
identical to the high-effort ones (`c11.effort.exactness`, one row per kind).

---

## 4. Tests and evidence

### 4.1 Unit tests — 48 cases, 17 suites

| Suite | What it pins |
|---|---|
| `C11Entropy` | `H0`/`H1`/`H2` against explicit references, including `H1`/`H2` on 1 KiB and edge sizes. |
| `C11Runs` | run counts and the longest run, including one run and all-distinct. |
| `C11Period` | smallest period per definition, including `p = n` (no repetition) and `p = 1`. |
| `C11Repeat16` | match counts and density; the `< 16` byte case. |
| `C11Skew` | all eight planes on chosen bit patterns. |
| `C11BitComplexity` | all-zero → `L=0`, alternating → `L=2`, 8-bit LFSR → `L=8`, and the digest across the word boundary. |
| `C11Fits` | exact affine and quadratic fits, and one mutation that breaks each. |
| `C11Stride` | column-structured input detected; `H(s)` against an explicit strided reference; constant columns contribute 0. |
| `C11Changepoint` | the tuple is consumed unchanged; a `where` shorter than `E` still works. |
| `C11Sampling` | sampled above the threshold with the recorded windows, and the sampled value recomputed from raw bytes with an independent aggregated reference. |
| `C11Merge` | 1 vs 4 workers, and the merge order, over a segmented corpus. |
| `C11Locality` | bytes outside `where` change nothing; a byte inside `where` changes something; C10's `E` is the locality range for `ChangePoint`. |
| `C11Reproducibility` | the recorded range and `param` reproduce every observation; hash iteration order cannot reach a value; segment data is not shared between probes. |
| `C11Errors` | every row of the §3.10 table. |
| `C11Authority` | C11 returns no term-shaped type; `kProbeKindCount` matches the enum. |

Every verified period passes a full independent byte check in the tests *and* in
the gate (`c11.period.full_check`, 28 rows), which is E4-I4 taken literally: the
check re-reads the whole range and compares `b[i]` with `b[i−p]`.

### 4.2 Gate evidence — 70 714 rows, 0 FAIL, 0 BLOCKED

| Group | Rows | What it proves |
|---|---|---|
| `c11.reference.*` | 301 | Every kind matches a reference written from the spec text with a different data structure or algorithm. |
| `c11.probe.set` / `c11.probe.order` / `c11.fields.*` | 29 + 28 + 88 + 28 | 25 observations per fixture, ascending kind/param order, no unused field non-zero, `where` equals the measured range, every field set by some kind. |
| `c11.reproducible` | 28 | Re-probing the same range and params reproduces every field. |
| `c11.locality.outside_where` | 28 | Mutating bytes on both sides of `where` leaves every observation identical. |
| `c11.period.full_check` | 28 | Every verified period passes a full independent byte scan. |
| `c11.reference.bitcomplexity*` | 84 | `L` matches the textbook BM and/or the recurrence holds over the whole range; the digest matches. |
| `c11.segmented.*` | 8 | Exact partitions, every leaf covered, per-fixture observation counts. |
| `c11.determinism.*` | 8 | 1 vs 4 workers identical; merge order as §5.4. |
| `c11.changepoint.*` | 26 | Tuple constants, evidence range, the verified predicate, and one observation per inserted change point with `value`/`aux`/`verified` copied from the tuple. |
| `c11.locality.changepoint_outside_E` | 1 | Mutating outside `E` leaves the tuple and the observation identical. |
| `c11.effort.*` | 6 | The §4.10 budget, and that a lower effort never changes a reported value. |
| `c11.errors.*` | 3 + 2 | `Invalid`/`Limit` on each contract violation. |
| `c11.names.independent` | 1 | Five labels, one digest. |
| `c11.coverage.*` | 17 | All 12 kinds, all 8 planes, both sampling paths, a verified period with `p < N`, a `ChangePoint` on a segment shorter than `E`, `Runs` with `max_run >= 3`, both exact fits, `L = 8` from a pinned LFSR, seven distinct strides, and locality checks. |
| `c11.isolation.*` / `c11.fixtures.probed` / `c11.summary.observations` | 5 + 1 + 1 | The authority boundary, and the totals. |

`specs_and_reports/v2/evidence/C11/SHA256SUMS` pins the header, the
implementation, the two C10 files it consumes, the TSV, the log and the corpus
table. The log is a fixed banner plus deterministic rows; the workflow greps it
for host, date, compiler, pid, timing and absolute-path text and fails on a match.

### 4.3 Reproducibility

Two independent runs to different `--out-root` produce byte-identical TSV, log,
corpus table and manifest, locally and in CI; the CI step `Determinism
(independent repeat run reproduces byte-identical evidence)` diffs all four. The
ASan+UBSan gate run reproduces the same four files, which is also a statement
about locality: a probe that read outside `where` would abort under ASan.

### 4.4 Locality at the gate's scale

Four segmented fixtures (`change-1MiB`, `short-change-8KiB`, `tile-4096-1MiB`,
`ramp-1MiB`) are partitioned by C10 into 353–40 140 leaves and probed at 1 and 4
workers. The gate checks the partition, the leaf coverage, the merge order, and
the four artefact-level invariants above; the per-leaf probe is exercised on
40 140 ranges in one fixture alone, which is what makes the "no cross-segment
state" claim measurable rather than aspirational.

### 4.5 Sanitizers

`make -f Makefile.c11 c11-test-san` builds the suite and the gate at
`-fsanitize=address,undefined -fno-sanitize-recover=all`, runs all 48 cases, runs
the gate, and diffs the four artefacts against the committed ones. Zero reports,
byte-identical evidence.

### 4.6 Isolation

`c11-isolation` is two targets, because a source scan and a symbol scan fail for
different reasons and should say so:

* `c11-isolation-source` — the forbidden-component include list; "the only
  `mapr/` headers are E1/C09/C10/C11"; no environment, clock, locale or
  randomness header **and** no such call; no floating point (with string literals
  stripped, so the `#error` message's "128-bit" is not a false positive); no
  term-shaped token.
* `c11-isolation` — `nm -C` on `e4_probe.o` for component symbols.

Every one of those is a `grep` whose status is checked with `!` rather than
`grep -c ... || true`, so a regex error (exit 2) fails the gate instead of being
mistaken for "no match". That is not hypothetical: an earlier version of these
rules had escaped `\(` sequences that made `grep` fail on every run, and the gate
still printed PASS. Each rule was then verified by injecting a violation and
confirming it fires — `double f();`, `1.5`, `<chrono>`, `<fstream>`,
`"mapr/e5_x.hpp"`, `struct Candidate`, `struct Ir` — and by confirming the clean
tree passes.

### 4.7 What CI found that local builds did not

The CI toolchain is GCC 15.2.0; local is GCC 12.2.0. Six runs failed, each for a
real defect in this work:

1. **`-Wconversion` on `v[123]`** — an `int` literal used as a `std::size_t`
   subscript. Fixed at the two reported sites, then across the whole test file
   (47 lines) rather than only where the compiler managed to complain.
2. **`-Wconversion` on implicit promotions in the textbook BM** — the reference
   in both the tests and the gate was rewritten with `std::size_t` indices and
   explicit 0/1 normalisation.
3. **`-Wnull-dereference` on `v[i] ^= x`** — GCC 15 cannot prove a vector is
   non-empty when the read-modify-write goes through `operator[]`'s data pointer.
   Those five mutation sites now use `.at()`, which is bounds-checked, cannot be
   null, and makes the locality tests strictly safer.
4. **The build-failure relay hid the diagnostic.** It echoed the whole `make`
   log as check-run annotations, and the annotation API caps how many it returns,
   so the one line that mattered was pushed out of the response. It now relays
   only error/warning lines with context and uploads `/tmp/c11_build.log` as an
   artifact.
5. **`grep -q` under `set -o pipefail`.** "Is this check group present?" was
   `cut -f1 "$TSV" | grep -qx "$prefix"`. `grep -q` exits at the first match,
   `cut` then takes SIGPIPE, and `pipefail` makes the pipeline report 141 — for a
   *successful* match. Every required group looked missing. The same bug turned
   `grep -c '...' || true` on a no-match file into an empty count that then
   failed an arithmetic comparison. Group presence and all row counters are now
   `awk`, which exits 0 and always prints a number; thresholds are grounded in
   the artefact (151 log rows, 56 summary rows, 29 `probe.set` rows).
6. **Two real gate defects surfaced before CI, while making the gate complete in
   time** — see §5 readings 4 and 5 (stride key, BM minimality).

---

## 5. Readings and decisions

Where the normative text admits more than one reading, the narrowest reading
consistent with it was implemented and is recorded here.

1. **`ChangeEvidence` lives in C10.** E4-I13 makes C10's §4.5.1 tuple the
   authority for `ChangePoint`, and C11 must not recompute §4.5. The tuple did
   not exist yet in a usable form, so it was added to C10 as a pure accessor over
   code that was already there — additive only, no line removed, no behaviour
   changed, C10 rebuilt and regated green at the same commit.

2. **`Stride` is the *column*-conditional entropy (§3.5).** The prompt's reading
   R3 names the conditional entropy of the byte at stride `s`; the implementation
   conditions on `(i mod s, b[i−s])`. This is the reading that is monotone in the
   number of contexts and therefore cannot go negative, which the discarded
   pair-only reading could. Both references reproduce it independently.

3. **`Period` is the smallest `p` with `b[i] = b[i−p]` for all `i >= p`, and it
   is reported only when verified.** "Verified" is a full byte check, not a
   sample; a period that fails the check is not reported at all.

4. **BM minimality is `L` = smallest degree, not `C_L = 1`.** The recurrence
   polynomial BM returns frequently has degree `< L` with trailing zero
   coefficients. Requiring `C_L = 1` would have rejected correct answers on most
   random planes; the gate instead verifies the recurrence over the whole range
   and the *minimality of `L`* against a textbook BM and (in tests) a brute-force
   rank computation.

5. **`Repeat16` and `H2` are exact at or below 2 MiB and sampled above it**, per
   §4.9's threshold; the sampled statistic is the entropy of the *aggregated*
   counts, not a mean of per-window entropies.

6. **`Observation::param` is per-kind**: the plane for `Skew` and
   `BitComplexity`, the window size (65536) for a sampled `H2`/`Repeat16`, and 0
   otherwise. This makes a sampled observation self-describing and makes the
   §5.4 merge key `(begin, kind, param)` total.

7. **`aux` is per-kind and always carries the second number a reviewer needs**:
   bytes measured (`H0`, `Skew`), longest run (`Runs`), match count
   (`Repeat16`), chosen stride (`Stride`), `(a, step)` packed (`AffineFit`), the
   constant second difference (`QuadraticFit`), the change-point offset
   (`ChangePoint`). A kind that has only one number reports `aux = 0`.

8. **`Stride` ties go to the smaller stride.** With `>` rather than `>=` when
   comparing gains, an equal gain from a larger stride does not displace the
   smaller one, so a purely periodic input reports the fundamental period rather
   than its multiple.

9. **A stride candidate with fewer than two blocks is skipped, not measured.**
   Treating its absent entropy as 0 would report a stride on a three-byte range.
   This is the defect that produced `aux=2, value=0` on a 3-byte fixture before
   the fix.

10. **`Limit` is 128 MiB per probe range.** §9 names the code but not the
    magnitude; the corpus is under 20 MiB and the largest leaf is far below it,
    so the value is a guard rail and not a working constraint.

11. **The §12.5 corpus table records whole-window observations plus every
    `ChangePoint` row**, not the full 1.7 M-observation segmented dump. The dump
    is 205 MB, is a pure function of the binary, and is regenerated byte for byte
    by any run; at that size it is a build artefact, not evidence a reviewer
    reads. 710 rows are committed and the full set is reproducible on demand.

12. **The segmented pass is probed at 1 and 4 workers on four fixtures**, not on
    all 29. The merge, ordering and worker-independence properties are
    combinatorial, and four fixtures cover the four shapes (change-point-driven,
    short change point, tiled, ramp) at 353–40 140 leaves.

---

## 6. Limitations and handoff to E4-G

### Limitations

* **Cost.** `BitComplexity` is `O(n·L/64)` and exact `Repeat16` is `O(n)` hash
  work; a 1 MiB random plane has `L ≈ 2^19`, so a whole-range probe of 1 MiB is
  seconds, not milliseconds. The gate therefore measures every kind on a 256 KiB
  window of the large fixtures (`§4` of the gate: the window starts a quarter of
  the way in, inside the mixed region of the constructed fixtures) and measures
  the two §4.9 sampling fixtures whole, because their sampling decision depends
  on the range length. This bounds the gate at ~64 s locally and ~3 min in CI. It
  is a *gate* cost, not a library one: `probe` does whatever the caller asks.
* **`Stride` is `O(s·n)` total** over the nine candidate strides, because each
  stride is one pass. That is the algorithm §4.8 describes; it is not sharded.
* **The segmented corpus is not exhaustively re-probed per leaf** in the gate.
  The `1 vs 4 worker` and merge-order properties are checked at 40 140 ranges on
  one fixture, and the per-leaf `Period` full check runs on every period
  observation in all four segmented fixtures, but the gate does not re-derive all
  25 kinds on each of the 1.7 M leaf-observations. The unit suite does that on a
  smaller corpus.
* **ChangePoint coverage depends on C10's grid.** A leaf whose `begin` is not on
  the `W + k·hop` grid cannot carry a change point, so `c11.probe.set` reports 25
  observations rather than 26 for most fixtures. That is C10's boundary rule, not
  a C11 gap.

### Handoff to E4-G

* `probe_all` already returns the merged, ordered observation list for an exact
  partition, and `observations_digest` is a stable per-range fingerprint; E4-G can
  use both directly.
* `bit_complexity()` and `probe_with_evidence()` are the two accessors E4-G will
  need: the first to check a polynomial without re-running BM, the second to
  inject C10's tuple so the integrated gate can prove `ChangePoint` locality
  without recomputing §4.5.
* E4-G's own §12.5 tables (`corpus.tsv`, `segments.tsv`) do not exist yet; this
  component writes only `observations.tsv`.
* The gate deliberately does **not** do the E4-G-only work: no `M-NAME` symlink,
  no shuffled-completion-order repeat, no cross-component tables. Those are
  E4-G's.

---

## 7. Acceptance checklist

| Requirement | Evidence |
|---|---|
| Twelve `ProbeKind` values, `u8`, ordinal order = merge order | `include/mapr/e4/e4_probe.hpp`; `C11Authority.KindCountMatchesTheEnum`; `c11.coverage.kinds` (12/12) |
| `Observation` with every named field, unused fields zero | `c11.fields.unused_zero` (28 rows), `c11.fields.present` (10 rows), `c11.fields.coverage` (10/10) |
| `probe`, `verify_period`, `ilog2_q24` | Header surface; `C11Entropy`, `C11Period`, `C11Errors`; `c11.reference.period`, `c11.period.full_check` |
| No floating point anywhere | Isolation scan `c11-isolation-source`, `c11.isolation.environment`; `-Wdouble-promotion -Wconversion` |
| No throw, no panic, no locale/clock/random/global mutable state | Isolation scans; `c11.isolation.*` rows |
| `Io` / `Invalid` / `Limit` | `c11.errors.*` (5 rows), `C11Errors` (4 cases) |
| Locality E4-I2/I3/I7/I8/I10/I12 | `c11.locality.outside_where` (28), `c11.reproducible` (28), `C11Locality.*`, `C11Reproducibility.*` |
| Probes never move boundaries | C11 takes `Segment` by `const&` and returns observations; `C11Reproducibility` re-derives from `where`; `c11.segmented.leaves` |
| Merge order = begin, kind, param | `c11.determinism.merge_order` (4), `C11Merge.*` |
| ChangePoint consumes C10's tuple, locality by E4-I13 | `c11.changepoint.*` (26), `c11.locality.changepoint_outside_E`, `C11Changepoint.*` |
| No terms/candidates/nodes/atoms, no global index, no classification, no name branching | `c11.isolation.no_terms`, `c11.names.independent`, `nm` check, `C11Authority.ReturnsNoTermShapedType` |
| E4 does not link E2–E7 | `c11-isolation`, workflow `nm` check, `C11 isolation (source scans + nm)` step |
| `Makefile.c11`, workflow, TSV, log, manifest, report | All present and committed; CI green |
| No build artefacts committed | `engine/obj/`, `engine/bin/` are in `.gitignore` |
| Warning-free strict build | `-pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`; CI green |
| Green CI with committed evidence | run [46607252377](https://github.com/nexuss0781/MARP/actions/runs/46607252377) at `cf941eb` |

**E4-G is not claimed.** C11 PROBE is complete; the integrated E4-G gate remains.
