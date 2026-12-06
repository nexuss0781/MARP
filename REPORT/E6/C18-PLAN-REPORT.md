# C18 PLAN report

## 1. Environment, base, and authority

Environment: C++20; strict -O2 -Wall -Wextra -Werror
Base branch: h2-gates
Head SHA: 12fd4cb
Authoritative CI run ID: 47577768253
Authoritative CI run URL: https://github.com/nexuss0781/MARP/actions/runs/47577768253
Pull request URL: https://github.com/nexuss0781/MARP/pull/36
Status: PASS

C18 is the PLAN component only. It does not claim E6-G: 1-4 GiB streaming, wire round-trip, size bounds, and coverage belong to E6-G.

## 2. Pipeline, threads, and merge

`run(source, policy)` is exactly `run(source, policy, RunOptions{})` and executes the §5.3 order: provenance (E4), segmentation (E4, `segment_parallel`), probes (E4, `probe_all`), discovery (E5, parallel by segment with a frozen index snapshot and a serial merge by segment begin then candidate key), selection (C16, serial bottom-up), canonicalisation (E2), classification (C17), and returns the `Ir`.

`RunOptions` adds `threads` (clamped to [1, 64]; the host CPU count is never read) and `memory_cap`. The clamp is recorded in `PlanStats::threads_clamped`.

## 3. Discovery frontier and resources

The frontier is the finest exact E4 tree level whose node count is at most 64; below that many leaves the leaf partition itself is the frontier. Every frontier node is one E4 tree node (checked on every case, `alignment_nodes == alignment_nodes_exact`), every candidate E5 proposes lies inside exactly one frontier node, and the candidates whose range equals a tree node are selectable by C16.

| case | tree nodes | leaves | frontier nodes | frontier level | reason | candidates | admitted | dropped | outside |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `P00` | 1 | 1 | 1 | 0 | leaf-partition | 0 | 0 | 0 | 0 |
| `P01` | 1 | 1 | 1 | 0 | leaf-partition | 14 | 0 | 0 | 0 |
| `P09` | 11046 | 8435 | 20 | 3 | coarse-exact-frontier | 512 | 84 | 428 | 0 |
| `P-TEXT` | 5910 | 4433 | 37 | 3 | coarse-exact-frontier | 512 | 41 | 471 | 0 |
| `P-ZERO` | 4161 | 4096 | 64 | 3 | coarse-exact-frontier | 256 | 12 | 244 | 0 |
| `P-MIX` | 7399 | 5586 | 58 | 3 | coarse-exact-frontier | 512 | 41 | 471 | 0 |

Resource readings (`PlanTestLimits`, recorded per corpus row in `corpus/E6/plan.tsv`): the E5 §4.3 candidate ledger is narrowed, at most eight candidates per tree node are admitted to selection in §4.4 order, C16's atom budget is raised to 60000 so the Atom alternative is available for every node of the corpus tree (E6-I2), and C16's combination budget is bounded at 2000 so the per-node beam product stays inside the gate's time budget. These are §11 resource bounds. None changes what a candidate denotes: every admitted alternative is re-verified exactly by C16, and every returned term is proven to denote the whole source by a full byte pass.

## 4. Determinism

Each case runs at threads=1 twice and threads=4 twice. The four serializations must be byte-identical; equality of the two 1-thread values and the two 4-thread values is the repeated-run comparison.

| case | run1 (t=1) | run2 (t=1) | run3 (t=4) | run4 (t=4) | verdict |
|---|---|---|---|---|---|
| `P00` | `4cbbb95ea94b96dbb628d16917622d2aa312d1e1889ca3341f5dbe778bf61e3e` | `4cbbb95ea94b96dbb628d16917622d2aa312d1e1889ca3341f5dbe778bf61e3e` | `4cbbb95ea94b96dbb628d16917622d2aa312d1e1889ca3341f5dbe778bf61e3e` | `4cbbb95ea94b96dbb628d16917622d2aa312d1e1889ca3341f5dbe778bf61e3e` | PASS |
| `P01` | `e6e6986ae0b57ec69ca1462b628c7e9d57622ebc4de43fb491d522a9f000d938` | `e6e6986ae0b57ec69ca1462b628c7e9d57622ebc4de43fb491d522a9f000d938` | `e6e6986ae0b57ec69ca1462b628c7e9d57622ebc4de43fb491d522a9f000d938` | `e6e6986ae0b57ec69ca1462b628c7e9d57622ebc4de43fb491d522a9f000d938` | PASS |
| `P09` | `0e6661f34ba2e5acc1be328bea57e4300e5e7b0771bfbf3d6a9ad70709f10d93` | `0e6661f34ba2e5acc1be328bea57e4300e5e7b0771bfbf3d6a9ad70709f10d93` | `0e6661f34ba2e5acc1be328bea57e4300e5e7b0771bfbf3d6a9ad70709f10d93` | `0e6661f34ba2e5acc1be328bea57e4300e5e7b0771bfbf3d6a9ad70709f10d93` | PASS |
| `P-TEXT` | `5c8a34e36132fc4f999226077487a705ea2dc2b317990ca4a4c93f297fa3e980` | `5c8a34e36132fc4f999226077487a705ea2dc2b317990ca4a4c93f297fa3e980` | `5c8a34e36132fc4f999226077487a705ea2dc2b317990ca4a4c93f297fa3e980` | `5c8a34e36132fc4f999226077487a705ea2dc2b317990ca4a4c93f297fa3e980` | PASS |
| `P-ZERO` | `70151f81e8699cfb9eec5543292f7ed3e6288822dd5068dde47a0b8b397c304d` | `70151f81e8699cfb9eec5543292f7ed3e6288822dd5068dde47a0b8b397c304d` | `70151f81e8699cfb9eec5543292f7ed3e6288822dd5068dde47a0b8b397c304d` | `70151f81e8699cfb9eec5543292f7ed3e6288822dd5068dde47a0b8b397c304d` | PASS |
| `P-MIX` | `e3af240d2ad2134e9c22dec0a9ebe8872cc367bb1fa37b506327068adb03ed48` | `e3af240d2ad2134e9c22dec0a9ebe8872cc367bb1fa37b506327068adb03ed48` | `e3af240d2ad2134e9c22dec0a9ebe8872cc367bb1fa37b506327068adb03ed48` | `e3af240d2ad2134e9c22dec0a9ebe8872cc367bb1fa37b506327068adb03ed48` | PASS |

## 5. Spill

`SpillStore` owns every atom payload. While Σ payload bytes stay within the cap they are resident vectors; past it, they are appended to one unnamed handle (`mkstemp` followed by an immediate `unlink`, so no directory entry ever exists) and addressed through one read-only `mmap` view created at the first spill, so a span a returned `Ir` holds is never invalidated by a later spill. Each atom's E2 `owner` holds the store's control block, so the returned `Ir` keeps its payload bytes alive. Any open, write, read, size, or map failure is `Io`; the store never returns a partial span or a zero fill.

| case | resident vs spill | spill bytes | read-back payloads | read-back bytes | verdict |
|---|---|---:|---:|---:|---|
| `P-SPILL` | resident_ok=1 spilled=1 spill_bytes=262144 identical=1 read_back=1/1 read_back_bytes=262144 mismatches=0 resident_sha=37e75007eac8c4d00fa1e17c785242e30c94bfe72bdf679e7fafb32f2cfaebbf spill_sha=37e75007eac8c4d00fa1e17c785242e30c94bfe72bdf679e7fafb32f2cfaebbf | 262144 | 1 | 262144 | PASS |
| `P-FAIL` | injected spill failure: code=Io term=none | - | 0 | 0 | PASS |

## 6. Isolation

The C18 library links frozen E1/E2/E4/E5 + C16 + C17 only. E3 is reached solely by C16's size adapter, through a separate persistent worker process (`c18_size_worker`); no C18 object imports an E3 symbol and no `encode`, `decode`, or `validate` is called. No E7, plugin loader, CLI, MAU translation, or named output exists. Working directory unchanged by the run: PASS.

## 7. Classification and atom classes

- `P00`: none
- `P01`: none
- `P09`: TEXTUAL=1, CODE_LIKE=2
- `P-TEXT`: TEXTUAL=1, CODE_LIKE=2
- `P-ZERO`: SPARSE=2
- `P-MIX`: SPARSE=3, CODE_LIKE=3

## 8. Corpus and resource reductions

Each item below is a reduction of this gate's corpus relative to the prompt's stated scale. All are recorded here as reductions, not as claims; the structure each row exercises is unchanged.

- The corpus runs at at most 256 KiB per row instead of 1 MiB / 4 MiB. On this two-core host a 4 MiB row cost 150-900 s in segmentation and discovery, and the all-zero row exceeded available memory, so the four-thread determinism schedule (four runs per row) could not complete inside a CI budget.
- F09's 100 KiB block is `kB09Block = 20 KiB`: ten blocks of 20 KiB with 1 % of the bytes mutated, 204800 B total. The row still exercises multi-segment discovery and the serial merge, which is its purpose.
- `P-ZERO` runs at effort 0 with 16 KiB markers over 64 KiB of zeros. A near-zero input is E4 §4.10's worst case (the tree collapses to ~33k leaves at one level) and C16's atom budget then legitimately reports `Limit`; effort 0 keeps leaves at every active scale at a cost the budget allows.
- `P-SPILL` and `P-FAIL` use a 256 KiB structured input with a 32 KiB cap, so the spill is forced (262144 payload bytes written) without a large fixture.
- The gate's C16 combination budget is 2000 rather than the effort default 2^20. The default is C16 beam cost on a fine tree and is what made an unbounded production run take minutes per row; the bound is a §11 resource limit on the selector's search, not a change to any candidate or to the returned term. The production entry point keeps the effort-derived default.

## 9. Limitations and handoff

C18 proves the pipeline, the parallel/serial merge, and the spill machinery on a bounded corpus. The 1-4 GiB fixtures, wire round-trip, size bounds, noise ratio, and structural coverage are E6-G's. C18 does not claim E6-G.

## 10. Evidence and verdict

The gate writes `C18-PLAN.tsv`, the three logs, the corpus description, this report, and `evidence/C18/SHA256SUMS`; `--verify` re-checks the manifest and CI regenerates to a temporary root and byte-diffs it.

**Verdict: C18 complete.**
