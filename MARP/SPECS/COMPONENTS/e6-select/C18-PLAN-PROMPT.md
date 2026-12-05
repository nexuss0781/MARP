# C18 — PLAN — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C18 `PLAN` — sub-component 3 of 4 of **E6 SELECT** (MARP2-E6). This is the pipeline, deterministic-parallelism, and bounded-memory component.
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.
**Base:** the latest **`h2-gates`** head **after the C16 SELECT PR is merged green**. Do not branch from `master` and do not start from PR #32's branch.
**Depends on:** C17 (`classify_atom`), C16 (`select`, `estimate_bits`, the size adapter), E1, E2, E3 (`encoded_size` only, through C16's adapter), E4 (provenance/segmentation/probes), E5 (`discover`, frozen index snapshot). **C18 MUST NOT link E7, the wire encoder, a plugin loader, or the integrated E6-G harness.**
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses. Strict `-O2 -Wall -Wextra -Werror`.
**Required outcome:** C18 is complete only when its acceptance checklist is satisfied by a **green GitHub Actions CI run** with implementation, tests, harness-generated evidence/log/manifest, and report committed and pushed, **and a pull request against `h2-gates` is open**. Do not self-merge. C18 does **not** claim E6-G.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with `SPECS/COMPONENTS/e6-select/SPECS.md` §5.3, §5.5, §11 and the frozen E4/E5 surfaces, implement it, and record the decision in the report.

> **Boundary:** C18 returns an `Ir`. It does not encode, decode, validate wire, write a named file, parse a command line, translate to MAU, or certify. Large 1–4 GiB fixture streaming, wire round-trip, size bounds, and coverage belong to E6-G.

---

## 1. Mission

Implement C18 PLAN:

1. `run(Source&, const Policy&)` — the full §5.3 pipeline ending in one canonical, classified `Ir`.
2. An additive `RunOptions` carrying `threads` and the memory cap; the normative signature keeps its deterministic default.
3. Parallel-by-segment discovery with a frozen index snapshot and a serial merge ordered by segment begin, then candidate key.
4. A spill-backed atom store so atom payloads do not have to remain in RAM.
5. Proof that output is identical at 1 and 4 threads and across repeated runs, on a bounded corpus.

C18 does not run the 1–4 GiB fixtures. It proves the pipeline and the spill machinery on small and moderate inputs; E6-G exercises the declared large fixtures.

---

## 2. Pipeline order

`run(source, policy)` executes in this order:

1. provenance (E4);
2. segmentation (E4), with the requested thread count;
3. probes (E4, parallel by segment — use `probe_all` with the leaf partition or a documented bounded reading);
4. discovery (E5, parallel by segment, frozen index snapshot, serial merge);
5. selection (C16, serial bottom-up);
6. canonicalisation (E2);
7. classification (C17);
8. return the `Ir`.

E7 adds encoding, self-verification, and atomic write. C18 stops at step 8.

- Merge order is segment begin, then candidate key. Completion order is discarded.
- Parallel discovery uses a frozen index snapshot; insertion happens in the serial merge.
- No wall-clock limit participates in a decision.
- No phase reads a file name, extension, or media type.

---

## 3. Discovery frontier

The E4 leaf partition is the default discovery frontier. For a small input whose base-level leaf count would make discovery meaningless (e.g., 64 B leaves on a 1 MiB input), pass a coarser exact E4 tree frontier (such as the 1 MiB scale) instead, provided every candidate still aligns exactly with a tree node.

- Record the chosen frontier level and the reason in the report.
- The gate checks exact candidate-to-node alignment on every case.
- Do not invent a frontier that is not present in the E4 tree.

---

## 4. Threads and determinism

- Add `RunOptions { u32 threads = 1; u64 memory_cap = ...; }` (name and defaults may follow project convention) and an additive `run(source, policy, options)` overload. The normative `run(source, policy)` must be deterministic and equivalent to `threads = 1`.
- Support at least 1 and 4 threads. Clamp out-of-range values deterministically and record the clamp; never read the host CPU count to change a result.
- The gate runs every case at `threads = 1` twice and `threads = 4` twice and requires four byte-identical harness serializations of the `Ir`.
- The harness serialization is private to the gate (atoms: length, SHA-256, payload; nodes: kind, args, params, length; root; total length). It is **not** the E3 wire and C18 must not call E3 `encode`.
- Parallel completion order, thread scheduling, address values, and hash-map iteration order must not influence the result.

---

## 5. Memory, atom ownership, and spill

- The source is streamed; provenance, segmentation, probes, discovery, and verification must not materialise a multi-GiB input.
- Atom payloads are owned through E2's `Atom::owner` (a `std::shared_ptr<void>`), so a returned `Ir` keeps its payload storage alive.
- Implement a spill store with unnamed temporary handles (e.g., `tmpfile()`/`mkstemp` immediately unlinked, or an equivalent OS-private handle). No named output file. The store is deleted on exit and on error.
- When the configured memory cap is reached, atom payloads spill to the store; atom payload spans may point into an `mmap`ed view owned by the store. Each atom's `owner` keeps the store/view alive for the returned `Ir`.
- Spill failure (open, write, read, or truncate) returns `Io`; it never yields a partial term or a zero fill.
- The gate must exercise a low cap (e.g., 256 KiB) on a multi-MiB input, prove spill occurred (a counter or a read-back check), verify every atom payload hash, and compare the spilled result with the non-spill result.
- Peak RSS and wall time are **report rows**, not binary gate values. The declared design bound is parent §13: encode 4 GiB `<= 256 MiB` RSS. C18 does not certify that bound on 4 GiB; it records the bounded-corpus measurement and the design.

If the frozen `Ir`/`Atom` ownership model cannot support a spill-backed returned `Ir` without changing E2, stop and record the narrowest alternative (e.g., a gate-only streaming consumer that finishes before the store closes) plus an errata proposal. Do not change frozen E2.

---

## 6. Errors

| condition | code |
|---|---|
| provenance/source mismatch | `Mismatch` |
| unreadable/short source during read | `Io` |
| spill open/write/read failure | `Io` |
| invalid segment/candidate alignment | `Invalid` |
| selection failure | the C16 code (`Invalid`/`Limit`) |
| atom/beam budget exhausted with no alternative | `Limit` |
| output term length mismatch | `Mismatch` |

No panic, no throw past `Result`, no partial term on error.

---

## 7. Bounded corpus

Use deterministic cases that do not require the 1–4 GiB fixtures:

| case | input | purpose |
|---|---|---|
| `P00` | empty | provenance/segmentation/empty term |
| `P01` | one byte `0xA5` | single atom |
| `P09` | F09 (10 × 100 KiB near-duplicates, 1 MiB) | multi-segment discovery and merge |
| `P-TEXT` | 4 MiB repeated text/tile | structured candidates, spill |
| `P-ZERO` | 4 MiB zeros | long zero runs, repeat/zero structure |
| `P-MIX` | 4 MiB mixed text + random + LFSR + zeros | alternative mix, multi-segment |
| `P-SPILL` | 2–8 MiB structured input with a 256 KiB cap | forced spill and read-back |
| `P-FAIL` | any case with an injected spill failure | `Io`, no partial term |

Generate them deterministically from fixed seeds and pinned constants; record id, length, SHA-256, and construction in `corpus/E6/plan.tsv`. No clock, environment, address, or random device may influence a case.

---

## 8. Tests and evidence

### 8.1 Tests

- Pipeline order and end-to-end `Ir` on P00/P01/P09/P-TEXT/P-ZERO/P-MIX.
- 1 vs 4 threads: four byte-identical serializations per case.
- Repeated runs: identical serialization.
- Merge order: shuffled completion order (if the harness can inject it) must not change the result; the serial merge sorts by begin then candidate key.
- Discovery frontier: exact alignment on every candidate; record the chosen level.
- Spill: forced spill, payload hash read-back, spilled vs non-spill equality, injected failure -> `Io`, no partial term.
- No named output file: source check and a runtime check that the working directory is unchanged.
- No E3 `encode`/`decode`/`validate`; no E7; no plugin; no CLI/MAU; no environment/file-name branching.

### 8.2 Evidence

Write from the gate process, never by hand:

```text
specs_and_reports/v2/gates/C18-PLAN.tsv
specs_and_reports/v2/logs/C18-PLAN.log
specs_and_reports/v2/logs/C18-PLAN-determinism.log
specs_and_reports/v2/logs/C18-PLAN-memory.log
specs_and_reports/v2/corpus/E6/plan.tsv
specs_and_reports/v2/evidence/C18/SHA256SUMS
REPORT/E6/C18-PLAN-REPORT.md
```

`C18-PLAN.tsv` columns:

```text
case  input_bytes  threads  run  nodes  atoms  selected_length  ir_sha256  spill_bytes  peak_rss_kib  verdict  log
```

`C18-PLAN-determinism.log` records the four serializations' hashes per case and the pairwise comparison. `C18-PLAN-memory.log` records the cap, spill bytes, peak RSS, and wall time. `corpus/E6/plan.tsv` records each case's exact construction and SHA-256.

`SHA256SUMS` hashes every evidence/log/corpus/report file the gate writes and every C18 source file that determines the result. The gate supports `--verify` and `--out-root`; CI regenerates to a temporary root and byte-diffs.

---

## 9. Build and CI

- Add `engine/Makefile.c18` (isolated). It builds the C18 library, `bin/c18_test`, and `bin/c18_gate` (plus the C16 size worker if needed). It links E1/E2/E4/E5 + C16 + C17 + C18; no E3 wire in the component, no E7, no plugin loader.
- Add `.github/workflows/e6-c18.yml`, named `MARP E6 C18 PLAN CI`. Run on push to `h2-gates`/`arena/**`, pull requests, and `workflow_dispatch`.
- The workflow must:
  1. **Isolation:** reject E3 `encode`/`decode`/`validate` in the C18 component; reject E7, plugin loader, wire worker (except the C16 size adapter), CLI/MAU, `dlopen`, and named-output APIs. `nm -u` on the C18 objects shows no E3 wire symbol; the only E3 request is C16's `size_only`.
  2. **No environment/clock/locale/random/file-name branching** in the C18 component. `tmpfile`/unnamed-handle spill APIs are allowed.
  3. **No floating point** in C18.
  4. **Build** with `-O2 -Wall -Wextra -Werror`; no warnings.
  5. **Unit tests:** `bin/c18_test` covers §8.1.
  6. **Gate:** `bin/c18_gate --out-root "$RUNNER_TEMP/c18"`; require exit 0 and every row `PASS` (or an honest `BLOCKED` row, in which case the workflow exits non-zero at the verdict step).
  7. **Determinism:** explicit 1-vs-4-thread and repeated-run comparison; require identical hashes.
  8. **Verify and repeat-diff** every artifact.
  9. **Sanitizers:** ASan+UBSan on the unit/gate suite; no findings.
  10. **Earlier manifests:** verify C17, C16, and the inherited E0–E5/H3 manifests; do not alter them.
- Timeout: 20 minutes. No build artifacts committed.

---

## 10. Deliverables

```text
include/mapr/e6/e6_plan.hpp
engine/src/e6/e6_plan.cpp
engine/src/e6/spill_store.hpp
engine/src/e6/spill_store.cpp
engine/src/e6g/c18_gate.cpp
engine/src/e6g/c18_cases.hpp
engine/src/e6g/c18_cases.cpp
engine/tests/e6/plan_test.cpp
engine/Makefile.c18
.github/workflows/e6-c18.yml
specs_and_reports/v2/gates/C18-PLAN.tsv
specs_and_reports/v2/logs/C18-PLAN.log
specs_and_reports/v2/logs/C18-PLAN-determinism.log
specs_and_reports/v2/logs/C18-PLAN-memory.log
specs_and_reports/v2/corpus/E6/plan.tsv
specs_and_reports/v2/evidence/C18/SHA256SUMS
REPORT/E6/C18-PLAN-REPORT.md
```

---

## 11. Report (`REPORT/E6/C18-PLAN-REPORT.md`)

Include:

1. Environment, base branch, head SHA, authoritative CI run ID and URL.
2. Files added/changed; what was reused from PR #32 and what was replaced.
3. Pipeline order, discovery frontier and its reason, thread clamp, serial merge, frozen snapshot.
4. Determinism: four serializations per case, exact hashes, 1 vs 4 threads, repeated runs.
5. Spill: store design, unnamed-handle lifetime, atom ownership, forced-spill case, read-back hashes, injected failure, peak RSS.
6. Isolation confirmations: no E3 encode/decode/validate, no E7, no plugin, no named output, no CLI/MAU, no environment/file-name branching.
7. Limitations and handoff: 1–4 GiB streaming, wire round-trip, size bounds, and coverage belong to E6-G. C18 does not claim E6-G.
8. Evidence manifest summary and the exact verdict: **C18 complete** or **C18 BLOCKED/FAIL** with reasons.

---

## 12. Acceptance checklist (green in CI)

- [ ] `run` implements the §5.3 order and returns a canonical, classified `Ir`.
- [ ] Additive `RunOptions` supports `threads` and the memory cap; the normative signature is deterministic.
- [ ] 1 vs 4 threads and repeated runs produce byte-identical `Ir` serializations on every case.
- [ ] Parallel discovery uses a frozen snapshot; serial merge by begin then candidate key; completion order discarded.
- [ ] Discovery frontier is an exact E4 tree frontier; every candidate aligns exactly; level and reason recorded.
- [ ] Spill store uses unnamed temporary handles; atom `owner` keeps payloads alive; forced spill and read-back verified; failure is `Io`.
- [ ] No named output file, no CLI, no MAU, no E7, no plugin, no E3 `encode`/`decode`/`validate`.
- [ ] No floating point, environment, clock, locale, randomness, or file-name/media-type branching.
- [ ] Build warning-free; tests pass; ASan/UBSan clean.
- [ ] Evidence gate-written, `--verify`-able, repeat-diff clean; earlier manifests green.
- [ ] Report committed with the exact CI run and a clear **C18 complete** verdict.
- [ ] Pull request against `h2-gates`; not self-merged.

---

## 13. Open the pull request

```bash
gh auth switch --user nexuss0781
git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "C18 PLAN: deterministic pipeline, threads, spill, evidence" \
  --body-file REPORT/E6/C18-PLAN-REPORT.md
```

- Base is `h2-gates`, never `master`.
- The PR body links the authoritative green CI run and states that the committed evidence matches it.
- If a PR for this branch exists, push and edit it; do not duplicate.
- **Do not self-merge.** Record the PR URL in the report and the final message.

**C18 is complete only when the checklist is satisfied by green CI with committed evidence and the PR is open. C19 PLUGIN starts from the merged C18 head.**
