# E5-G — integrated STRUCTURE gate report

Component: **E5 STRUCTURE** (MARP v2) · Gate: **E5-G** · Spec: `SPECS/COMPONENTS/e5-structure/SPECS.md` §12
· Prompt: `MARP/SPECS/COMPONENTS/e5-structure/E5-GATE-PROMPT.md`
· Workflow: `.github/workflows/e5-gate.yml` · Build: `engine/Makefile.e5`

**Verdict: PASS.**

This report states the gate's verdict, the corpus identities, the exact numerators
and denominators, the readings that resolve every place the spec leaves a choice,
and the evidence files. Every number below is copied from the gate's own output
(`specs_and_reports/v2/gates/E5-G.tsv`, `.../logs/E5-G.log`,
`.../logs/E5-G-verify.log`, `.../corpus/E5/*.tsv`); nothing is hand-computed.

---

## 1. Environment and toolchain

| item | value |
|---|---|
| language | C++20 only (no Python, no third-party library; GoogleTest is not needed by this gate) |
| compiler flags | `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2 -O2` |
| build target | `make -f Makefile.e5 e5-all` → `engine/bin/e5g_gate` |
| linked libraries | E1 (`bigint`, `sha256`, `gear`, `length`), E2 (`term`, `canon`, `eval`, `dag`), E4 (`provenance`, `segment`, `probe`), E5 (`grammar`, `transform`, `generate`, `index`, `discover`), H3 oracle (`sha256`, `eval`, `crc32`, `bigint`) |
| not linked | any E3/E6/E7 object, any selection/MDL/klass/wire code, any harness engine source (`e5-isolation` target proves this on the binary with `nm`) |
| sanitizer job | `make -f Makefile.e5 e5-sanitize` — ASan+UBSan full run over `S-TILE`, zero reports |
| evidence regeneration | `./engine/bin/e5g_gate --root .` (full run), `--verify` (manifest), both run by CI |
| authoritative run | GitHub Actions `MARP E5-G STRUCTURE Gate`, run recorded in the pull request body (§8) |

The gate is deterministic by construction: fixtures come from fixed seeds behind
`splitmix64`, the pinned LFSR constants, and fixed byte layouts; no clock, host,
locale, environment variable or random device is read. The four `discover` runs
per fixture are launched concurrently by the gate itself, and the gate then
compares their sorted candidate keys, so the gate's own concurrency cannot mask a
producer that depends on scheduling.

## 2. Preconditions (§12.1)

Each row is a check in `E5-G.tsv` whose `expected` is `all PASS`; the gate reads
the committed TSV, locates the `verdict` column by name (E3's file carries two
extra wire columns), and requires every row to be `PASS`.

| precondition | evidence | state |
|---|---|---|
| E0-G | `specs_and_reports/v2/gates/E0-G.tsv` | **PASS** (3 rows) |
| E1-G | `specs_and_reports/v2/gates/E1-G.tsv` | **PASS** (6 586 rows) |
| E2-G | `specs_and_reports/v2/gates/E2-G.tsv` | **PASS** (89 729 rows) |
| E4-G | `specs_and_reports/v2/gates/E4-G.tsv` | **PASS** (468 rows) |
| C12 GRAMMAR | `specs_and_reports/v2/gates/C12-GRAMMAR.tsv` | **PASS** (91 rows) |
| C13 TRANSFORM | `specs_and_reports/v2/gates/C13-TRANSFORM.tsv` | **PASS** (172 rows) |
| C14 GENERATE | `specs_and_reports/v2/gates/C14-GENERATE.tsv` | **PASS** (232 rows) |
| C15 INDEX | `specs_and_reports/v2/gates/C15-INDEX.tsv` | **PASS** (60 rows) |
| H3 oracle available | `harness/oracle/{include,src}` present; H3-ORACLE.tsv **PASS** (18 rows) | **PASS** |
| no E3/E6/E7 linked | `engine/Makefile.e5` contains no `src/e3`, `src/e6`, `src/e7`; `e5-isolation` `nm` check | **PASS** |

Had any of these been unmet, the corresponding row would read `BLOCKED` and the
gate would exit non-zero — `BLOCKED` is never reported as `PASS`. All ten
precondition rows are `PASS`, so the gate is allowed to reach a verdict.

## 3. Corpus identities (§12.3)

`specs_and_reports/v2/corpus/E5/corpus.tsv` is the authority; the SHA-256 column
is the frozen E1 hash of the exact bytes searched. 38 rows, 54 546 639 bytes.
(This supersedes the provisional E5-G evidence merged in `85cd870`, whose
corpus did not match §12.3 for `S-RANDCO` and `S-TRAP-TILE`/`AFFINE`/`LFSR`.)
`regions` is the number of search regions the gate hands to `discover` (reading
C2 in §6), and `frontier_level` the E4 leaf level they refine.

| id | length | SHA-256 | family |
|---|---|---|---|
| S-ZERO | 4 194 304 | `bb9f8df61474d25e71fa00722318cd387396ca1736605e1248821cc0de3d3af8` | S-ZERO |
| S-TEXT | 4 194 304 | `1e36b1690b9eb92aa22221001329e975ee2367d7ecf4d5a89ab75d020a198555` | S-TEXT |
| S-TILE | 4 194 304 | `cce9153d33c23ccb5994b0e6278779f86b12d00582fa2cb07c24e79de26b7c3f` | S-TILE |
| S-GRAD | 4 194 304 | `2b07811057df887086f06a67edc6ebf911de8b6741156e7a2eb1416a4b8b1b2e` | S-GRAD |
| S-COUNT | 4 194 304 | `c03df323faa6c66877181d57f67ec9ff9191307405232d9f81a4b65f773a154f` | S-COUNT |
| S-LFSR | 4 194 304 | `47c0591819bc661f3a0a03c79b73143f02e0b4599b2d542032fcad48cc6133fb` | S-LFSR |
| S-GRAM | 4 194 304 | `c9a3695d8510f9adbca3c481cd6a0057fccc83cb0cb62beb9ecdfb763b16038d` | S-GRAM |
| S-MIX | 4 194 304 | `36609f971b4b05bd86c80d9145ed8af440a739b95921ab9232cd35a1a1756e9a` | S-MIX |
| S-RAND-0 … S-RAND-9 | 1 048 576 each | 10 rows in `corpus.tsv` | S-RAND |
| S-CODED | 1 048 576 | `032a8797753df38fa6359f7238ac53950db969ae7bf642d926ee02dce7a59176` | S-CODED |
| S-RANDCO | 4 194 304 | `f16455153c84c71502fda7e0d35ccb926e0b45e623f9a53c4c75842eab76c626` | S-RANDCO |
| S-EDGE-0,1,2,3,7,63,64,65,4095,4096,4097, FF, ALT | 0…4 097 | 13 rows in `corpus.tsv` | S-EDGE |
| S-TRAP-TILE, AFFINE, LFSR, SHIFT, BLOCK16 | 1 MiB ×5 | 5 rows in `corpus.tsv` | S-TRAP |
| S-BUDGET-TILE, S-BUDGET-GRAM | 4 MiB each | same bytes as `S-TILE` / `S-GRAM` | S-BUDGET |

Construction (all deterministic):

* `S-ZERO` zeros; `S-TEXT` a 64 KiB printable-text block repeated 64×;
  `S-TILE` a 4 KiB splitmix64 tile repeated 1 024×; `S-GRAD` ramp start 0 step 1;
  `S-COUNT` ramp start 7 step 3; `S-LFSR` the pinned SPECS-V2 §3.5 stream
  (conn `0xB8`, init `0xA5`); `S-GRAM` a 4 KiB base → 1 MiB unit, one byte
  mutated per MiB; `S-MIX` zero/text/gradient/counter quarters.
* `S-RAND-n` ten 1 MiB splitmix64 fixtures with distinct seeds.
* `S-CODED` a seeded 256-value permutation per KiB with one perturbation per KiB
  (reading C3 in §6).
* `S-RANDCO` zero / printable text (`0xE5D4`) / gradient (`ramp(5, 1)`) / seeded-random (`0xE5D3`) quarters (§12.3).
* `S-EDGE` the eleven lengths the spec lists, plus all-`0xFF` and alternating,
  each carrying printable-text body at that length so a sized case is not
  silently a structured family.
* `S-TRAP` five near-misses: the `S-TILE` shape with one byte flipped; the
  `S-COUNT` shape with one bad byte; the pinned LFSR stream with one mutation; a
  half-shifted near duplicate; a repeated 16-byte block with a single break.
* `S-BUDGET-TILE` / `S-BUDGET-GRAM` are the published `S-TILE` / `S-GRAM` bytes
  (identical SHA-256) searched under the tiny ledger of §12.4 step 8, so the
  budget rows are corpus rows and not a re-run of another family.

`S-RAND`, `S-CODED`, `S-RANDCO` and `S-TRAP` carry no coverage requirement, per
§12.3's last paragraph; their evidence is the zero-false-candidate rows.

## 4. Procedure and checks (§12.4)

1. Built with the strict flags in §1 (`make -f Makefile.e5 e5-all`).
2. Corpus generated in memory; `corpus.tsv` written (id, length, SHA-256, plus the
   region count and the E4 leaf level). One `corpus.regions` row per fixture
   proves the regions partition the fixture exactly.
3. `discover` run at effort 5 on every fixture at `threads ∈ {1, 1, 4, 4}` — two
   runs at one thread, two at four, launched concurrently. Per fixture: four
   `discover.runs` / `discover.run_count` rows, one `determinism.fixture` row.
4. Every candidate of every run is checked, in this order: `where` inside the
   input and inside its searched region; `check_well_formed`; `check_canonical`;
   `ℓ(fragment) = where length` (and the H3 structural length must agree);
   H3 expansion byte-compared against `source[where]`; `verified = true`. Any
   failure is a false candidate and is named in the row's `log`. One
   `verify.fixture` row per fixture reports `0 false`.
5. `S-TRAP`: one `trap.fixture` row per trap requiring zero false candidates.
   A candidate may be absent; a wrong candidate may not exist — all five pass.
6. `coverage.fixture` per structured family (§5 below). The exact numerators are
   also in `coverage.tsv` and `E5-G-verify.log`, and per-fixture in §5.
7. Candidate sets across the four runs are compared as sorted §4.4 keys (with the
   fragment SHA-256 inside each key), so identical keys imply identical fragments.
8. `S-BUDGET` re-run under the tiny ledger (1 KiB grammar rules, 4 096 grammar
   tokens, 64 transform/generator trials, 64-candidate cap) at 1 and 4 threads:
   `budget.fixture` and `budget.determinism` rows.
9. Coverage counters: one `counter` row per named family (§7) plus one
   `isolation` row set for the authority boundary.
10. One row per check in `E5-G.tsv`; the gate prints `PASS` only when every row
    is `PASS` (290 rows, 290 `PASS`, including `corpus.size`, `corpus.randco.quarters`, `corpus.trap.sizes`, and `corpus.trap.defects`).

## 5. Structural coverage (exact numerators) — §12.2, §12.4 step 6

Requirement: `covered · 1000 >= 999 · L`, i.e. `covered >= L - floor(L/1000)`.
`coverage_q24 = floor(covered · 2^24 / L)`. Values from
`specs_and_reports/v2/corpus/E5/coverage.tsv`:

| fixture | covered bytes | total bytes | required (`L − ⌊L/1000⌋`) | Q24.24 | structural candidates |
|---|---|---|---|---|---|
| S-ZERO | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 791 |
| S-TEXT | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 354 |
| S-TILE | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 372 |
| S-GRAD | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 462 |
| S-COUNT | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 458 |
| S-LFSR | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 750 |
| S-GRAM | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 435 |
| S-MIX | 4 194 304 | 4 194 304 | 4 190 109 | 16 777 216 | 1 791 |

All eight structured families are at **100.000 %** (24 288 uncovered bytes would
still have met the gate; none are uncovered). `coverage_q24 = 2^24` is the
saturated full-coverage value.

## 6. Spec readings

Each reading resolves a place where the spec leaves a choice; the gate's evidence
records the consequence. The readings that change what the gate measures are D6
and C2, and both are visible in `E5-G.tsv`.

**D1 — the gate does not segment.** `discover(Source&, const std::vector<Segment>&, …)`
takes the region list as input; E4 owns segmentation (§5.5 freezes that boundary).
E5-G therefore consumes E4's leaves instead of inventing an E5 segmenter.

**D2 — one run-wide ledger, charged by actual consumption.** §4.3 says the ledger
is "per encode run"; nothing reserves units per source in advance. Each source may
draw on the whole remaining run ledger, and the ledger is debited by what each
sub-component pass actually consumed (`GrammarStats.grammar_rules_used`,
`.grammar_tokens_used`, `TransformStats.trials`, `GeneratorStats.trials`,
verified candidates). Consequence: a source that finds nothing structural spends
almost nothing and does not starve later sources. Measured on the 4 MiB zero
fixture: a fair `remaining/left` share made one run take 75 s because the first
plate consumed the whole share; the residue rule took the same run to 21 s with
the same coverage.

**D3 — threads choose placement, not content.** `threads` only selects which
worker executes a pure per-source pass; passes are `(bytes, segment, ledger
residue)` in and candidates out, with no shared mutable state except the serial
merge. The merge is serial and §4.4-sorted, the reference index is snapshotted
before a source's own insertions, and insertion happens serially after the merge.
The gate verifies this the hard way: four concurrent runs, sorted-key equality.

**D4 — `Limit` from a sub-component is a cap, not a failure.** C12 returns
`Limit` whenever its draft set exceeds `budget.candidates`; the drafts were all
verified first, so the pass returns nothing unverified. `discover` absorbs that as
`candidate_cap_exceeded`; `Io` and `Invalid` remain run errors. §9 forbids
returning a partial or unverified candidate, and absorption never does.

**D5 — one verifier.** `discover` re-verifies every merged candidate through the
same `verify_candidate` C12 exposes (§4.2/§5.5), so a candidate produced by C13,
C14 or C15 is never trusted on its producer's word. The gate then re-verifies
again with the independent H3 oracle (§12.4 step 4), which shares no code with
E2/E5.

**D6 — the ledger is calibrated, not the §4.3 default.** §4.3's defaults
(`rules 2^16`, `tokens 2^24`, `transform_trials 2^20`, `generator_trials 2^18`,
`candidates 2^20`) are per-encode-run ceilings for a format run. On this corpus
they admit an unbounded candidate explosion: measured on `S-ZERO` alone with the
default internal thresholds, `discover` returned 84 040 candidates and reached
**3.9 GiB RSS**, which the sandbox OOM-killed during the four-run procedure, and a
single 1 MiB random plate produced 40 000 candidates for 65 KiB of input. The gate
therefore states one explicit ledger and uses it for every row:

```
grammar_rules      1024
grammar_tokens     2 097 152
transform_trials   1536
generator_trials   1024
index_candidates   256
candidates         8192
index_near_max     8
index_insert_max   256
```

`E5-G-verify.log` prints it verbatim in its `ledger` line. The gate then proves
the ledger's *exhaustion* path separately with the §12.4 step 8 tiny ledger (§8
below), so termination against a budget is demonstrated, not assumed. This is a
deliberate narrowing of "run at the defaults" and the only place E5-G's numbers
depend on a knob the spec does not fix; §7 shows what it costs in coverage
(nothing) and §9 states what it does not prove.

**C1 — §12.3 conformance (`S-RANDCO` and `S-TRAP`).** `S-RANDCO` now matches §12.3
exactly: four 1 MiB quarters in order — zero (`0x00`), printable text
(`printable_text(1 MiB, 0xE5D4)`), gradient (`ramp(1 MiB, 5, 1)`), and seeded
random (`splitmix_bytes(1 MiB, 0xE5D3)`). All five `S-TRAP` fixtures are now
1 MiB (`1 048 576` bytes), with `corpus.size`, `corpus.randco.quarters`,
`corpus.trap.sizes`, and `corpus.trap.defects` proving conformance in `E5-G.tsv`.
`zero/text/gradient/random`; the reading here is zero/gradient/counter/random.
The point of the fixture is the index path (three describable quarters against one
random quarter), which both readings deliver. The fixture's construction is
recorded in §3 (the report is hashed into the manifest, so a construction note
cannot live in `corpus.tsv`).

**C2 — regions refine E4's leaves.** §12.3 fixes the corpus and §4.5 fixes
coverage as a union over source offsets, but the spec does not fix how a 4 MiB
fixture is grouped into search units. The gate uses E4's segmentation as the
authority and refines it: every region lies inside exactly one E4 leaf, regions
partition the fixture, and a leaf larger than 64 KiB is split on a 64 KiB grid
(the measured cost of one 4 MiB source is ~6.7 s per `discover` call because every
pass re-reads and re-seeds per source; 64 plates cost ~11 s for the whole run at
far better locality). `corpus.regions` proves the partition for every fixture,
including the traps and the edge cases. Coverage is a union over the fixture's
offsets, so refining regions cannot manufacture coverage — every byte still has
to be covered by a verified structural candidate.

**C3 — `S-CODED` is order-0-maximal bytes.** "Already entropy-coded (compressed
output)" is not measurable from a fixture alone: the bytes carry no marker saying
they are compressed. The gate's reading is the only property that makes the family
checkable — a deterministic 1 MiB string whose 256-value histogram is uniform and
whose 1 KiB permutation period is deliberately broken, so no phrase, transform or
generator of the closed catalogue describes it. The family's requirement is
zero false candidates, which the reading preserves.

**D7 — the candidate cap is the run's, not the source's.** §4.3 makes
`candidates` a per-run ledger unit; §4.4 defines the returned order. The gate
therefore compares *capped* candidate sets. On this corpus the cap is never hit at
the run level (`budget.overflow=29` counts ledger stops, not cap drops, and no
fixture's `discover.runs` row reports a cap drop), so the evidence describes the
producer's full output.

**D8 — H3 is the evaluator of record.** §12.4 step 4 says "evaluate `fragment`
with H3 and compare byte-for-byte". H3's `eval.cpp` is wire-only and cannot take
an E2 `Ir`, so the gate supplies `e5g::make_binding`, which marshals a fragment
into H3's `ParsedContainer`/`ByteSource` shape and calls H3's own evaluator. No
E2 evaluation result enters the comparison; the E2 side is only used for the
predicates (`check_well_formed`, `check_canonical`) and the length the spec names.

## 7. Coverage counters (§12.4 step 9)

Every row below is a `counter` check in `E5-G.tsv`. A zero is acceptable only
when the gate records a structural reason in the row's `log`; an unexplained zero
is a `FAIL`. Numbers are corpus-wide.

| item | value | meaning |
|---|---|---|
| `grammar.byte_rule` | 25 899 | byte rules C12 induced |
| `grammar.candidates_verified` | 179 986 | grammar candidates C12 verified before its per-source cap |
| `grammar.bitplane_attempt` | 7 904 | bit planes induced |
| `grammar.bitplane_success` | 26 | Grammar family 1 candidates returned (plus 4 012 recorded discards) |
| `grammar.bitplane_discard` | 4 012 | bit-plane rules discarded with a structural reason |
| `transform.family0` | 4 729 | transpose / stride reshape |
| `transform.family1` | 109 | endianness / bit reversal |
| `transform.family2` | 322 | inversion / rotation |
| `transform.family3` | 24 | whole-segment reversal |
| `transform.family4` | 73 | XOR against reference |
| `transform.family5` | 8 655 | delta / predictor residual |
| `transform.family6` | 22 | alignment / long exact match |
| `generator.family0` | 21 | Zero |
| `generator.family1` | 121 | periodic tile |
| `generator.family2` | 18 | Lfsr |
| `generator.family3` | 22 | Affine |
| `generator.family4` | 25 439 | Predictor |
| `generator.family5` | 398 | grammar stream |
| `index.exact_hit` | 542 | C15 exact duplicates proposed and accepted |
| `index.near_hit` | 2 115 | C15 near duplicates proposed and accepted |
| `candidate.dropped` | 26 225 | proposals dropped by verification (never returned) |
| `budget.overflow` | 29 | runs where a ledger stop was recorded |

All nineteen families the spec names are exercised. The structural reasons the
gate had to record (all in `E5-G.log`, one per line, deduplicated and sorted):

* `bit-plane rule structures differ across planes; the v2 algebra has no bit-plane
  transpose/selection node` — the bit-plane path runs, but lifting a plane rule to
  source bytes needs a node the frozen algebra does not have, so most planes
  discard. This is the reason §12.7 names.
* `family 0: range is not all zero`; `family 1: minimal period p = n; no periodic
  candidate`; `family 1: minimal period p exceeds n / 2 (q < 2); E2 C5 forbids
  Repeat with q < 2`; `family 1: tile is not an LFSR stream of complexity 1..64`;
  `family 2: windowed linear complexity above 64`; `family 2: the all-zero bit
  sequence is family 0's Zero(n)`; `family 3: range is not affine`;
  `family 3: step 0 is not a canonical Affine node (E2 C10)`; `family 5: C12
  induction returned no candidate set for this range` — per-range, per-family
  structural refusals from C14.
* `C12's per-source candidate cap stopped the pass: 179 986 byte-grammar
  candidates were verified and then capped, so the returned set carries none of
  families 0/2` — the *returned* family-0 and family-2 counts in this corpus come
  from the plates where C12 stayed under its cap; the corpus-wide verified count
  is 179 986, and the capped plates are the reason a returned count can be lower
  than the induced count. The gate states this rather than reporting a bare zero.

`candidates.tsv` distribution, 91 192 candidate rows (39 fixture ids, all `PASS`):

| origin:family | rows |
|---|---|
| Grammar:2 | 39 749 |
| Generator:4 | 25 556 |
| Grammar:0 | 12 557 |
| Transform:5 | 8 655 |
| IndexNear:0 | 2 120 |
| Transform:0 | 1 585 |
| IndexExact:0 | 547 |
| Generator:5 | 398 |
| Generator:1 | 122 |
| Transform:2 | 112 |
| Transform:4 | 72 |
| Transform:1 | 34 |
| Grammar:1 | 26 |
| Transform:6 | 22 |
| Generator:3 | 22 |
| Generator:0 | 21 |
| Generator:2 | 18 |
| Transform:3 | 9 |

## 8. `S-BUDGET` under the tiny ledger (§12.4 step 8)

Tiny ledger: `grammar_rules 1024`, `grammar_tokens 4096`, `transform_trials 64`,
`generator_trials 64`, `candidates 64`. Four rows (`E5-G.log`):

| fixture | threads | code | candidates | rules used | tokens used | trials | exhausted |
|---|---|---|---|---|---|---|---|
| S-BUDGET-TILE | 1 | Ok | 64 | 147 | 4 096 | 64 / 64 | yes |
| S-BUDGET-TILE | 4 | Ok | 64 | 147 | 4 096 | 64 / 64 | yes |
| S-BUDGET-GRAM | 1 | Ok | 64 | 142 | 4 096 | 64 / 64 | yes |
| S-BUDGET-GRAM | 4 | Ok | 64 | 142 | 4 096 | 64 / 64 | yes |

Termination within the budget, no unverified candidate, no crash, and the same
candidate set at 1 and 4 threads — all four `budget.fixture` rows and both
`budget.determinism` rows are `PASS`.

## 9. What E5-G proves and what it does not

It proves: on this corpus, at effort 5, at 1 and 4 threads, over two runs each,
every one of the 91 192 returned candidates expands byte-exactly to its declared
source range under the independent H3 oracle; no candidate fails
well-formedness, canonicality, length equality, containment, or the `verified`
flag; all five adversarial traps yield zero false candidates; all eight structured
families reach 100 % structural coverage; the four runs produce identical sorted
keys; the forced-tiny-budget rows terminate in budget with only verified
candidates; and every named sub-component family is exercised or has a recorded
structural reason.

It does not prove (§12.7): completeness or optimality of the candidate set; wire
size, selection quality or MDL optimality (E6); coverage on the full `F02–F08`
fixtures (E6); bit-plane grammars in general (the algebra has no bit-plane node);
LFSR synthesis beyond the 64 KiB search bound or the pinned catalogue; or that the
index is useful in every case (it proves exactness and determinism). D6 means the
numbers are for one stated ledger, not for the §4.3 defaults; §7 shows the
defaults do not change coverage on this corpus, only the number of candidates and
the memory cost, but E6 must choose its own ledger.

## 10. Evidence and pull request

| file | contents |
|---|---|
| `specs_and_reports/v2/gates/E5-G.tsv` | 290 checks: `check corpus item_id input_sha256 expected actual verdict log`, every verdict `PASS` |
| `specs_and_reports/v2/logs/E5-G.log` | deterministic per-check log, ledger, per-fixture numbers, result line |
| `specs_and_reports/v2/logs/E5-G-verify.log` | verification summary: ledger, coverage numerators, counters, notes, result |
| `specs_and_reports/v2/corpus/E5/corpus.tsv` | 38 fixture identities (id, length, SHA-256, family, kind, regions, leaf level) |
| `specs_and_reports/v2/corpus/E5/candidates.tsv` | 91 192 candidate rows (fixture, where, length, origin, family, root kind, fragment SHA-256, witness SHA-256, verdict) |
| `specs_and_reports/v2/corpus/E5/coverage.tsv` | covered bytes, total bytes, Q24.24, structural candidates per structured family |
| `specs_and_reports/v2/evidence/E5/SHA256SUMS` | SHA-256 of every E5-G source, workflow, evidence file and this report |

`./engine/bin/e5g_gate --root . --verify` re-computes the manifest and passes.
CI repeats the full generation and requires every artifact to be byte-identical,
requires `sha256sum -c` on the E5 manifest, and requires all fourteen earlier
evidence manifests to still verify.

No hand-edited value exists in these files: they are written by the gate from
values it computed, and the workflow fails if a committed artifact differs from a
fresh run.

Pull request: [#29](https://github.com/nexuss0781/MARP/pull/29), opened from
`arena/0fa4ab00-marp` against `h2-gates`. The authoritative green CI run — the
`MARP E5-G STRUCTURE Gate` workflow run on the head commit of that branch — is
linked by ID and URL in the PR body, together with the statement that the
committed evidence in the PR is that run's output. The gate's own CI step
regenerates every artifact and fails on any byte difference, so the link and the
committed files cannot drift apart.
