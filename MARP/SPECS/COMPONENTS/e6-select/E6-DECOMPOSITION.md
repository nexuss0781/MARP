# E6 SELECT — Component decomposition and execution order

**Status:** execution plan for E6. `E6-G` remains the only normative gate (`SPECS/COMPONENTS/e6-select/SPECS.md` §12). This document splits the E6 work into the four responsibilities the spec names in §3 and sequences them as separate work orders, mirroring C09–C11 (E4) and C12–C15 (E5).

**Why:** the monolithic E6-G attempt (PR #32, head `c1a0742`) reached a genuine `BLOCKED` state on two independent gaps — C16's §7.4 wire-byte tie-break and C18's spill-backed streaming path — while C17 was already proven. One gate cannot close four independent responsibilities without hiding which one failed. Each component now gets its own build, workflow, evidence, report, and PR.

---

## 1. Order

| order | work order | scope | closure evidence | CI workflow |
|---|---|---|---|---|
| 1 | **C17 CLASSIFY** | `classify_atom`, §4.7–§4.8 decision list, §12.3 KAT amendment | `gates/C17-CLASSIFY.tsv`, `logs/C17-CLASSIFY.log`, `logs/C17-CLASSIFY-repeat.log`, `corpus/E6/classify.tsv`, `evidence/C17/SHA256SUMS`, `REPORT/E6/C17-CLASSIFY-REPORT.md` | `e6-c17.yml` |
| 2 | **C16 SELECT** | `select`, `estimate_bits`, §4.2–§4.5, §7.4 tie-break, assembly, corruption abort | `gates/C16-SELECT.tsv`, `logs/C16-SELECT.log`, `logs/C16-SELECT-tiebreak.log`, `corpus/E6/select.tsv`, `evidence/C16/SHA256SUMS`, `REPORT/E6/C16-SELECT-REPORT.md` | `e6-c16.yml` |
| 3 | **C18 PLAN** | `run`, pipeline order, 1-vs-4 threads, serial merge, spill ledger, bounded memory | `gates/C18-PLAN.tsv`, `logs/C18-PLAN.log`, `logs/C18-PLAN-determinism.log`, `logs/C18-PLAN-memory.log`, `corpus/E6/plan.tsv`, `evidence/C18/SHA256SUMS`, `REPORT/E6/C18-PLAN-REPORT.md` | `e6-c18.yml` |
| 4 | **C19 PLUGIN** | §5.4 interface, default-disabled path, no loader, isolation | `gates/C19-PLUGIN.tsv`, `logs/C19-PLUGIN.log`, `evidence/C19/SHA256SUMS`, `REPORT/E6/C19-PLUGIN-REPORT.md` | `e6-c19.yml` |
| 5 | **E6-G** | integrated F00–F15 gate, E3+H3 round-trip, four wires, size bounds, coverage | existing `E6-G` evidence set | `e6-gate.yml` |

**Why C17 first:** it is already implemented and the 4 KiB KAT defect is proven and amended. Closing it first freezes `classify_atom`, the class numbering, the KAT manifest, and the §12.3 amendment, and removes the largest specification ambiguity from C16's path. `classify_atom` is also C16's provisional class source.

**Why C16 second:** the remaining true blocker is the §7.4 final tie-break. It belongs to selection alone and can be tested on bounded synthetic trees without the pipeline or the wire.

**Why C18 third:** streaming, spill, and 1-vs-4-thread determinism need `select`; they are independent of the wire format. C18 proves the pipeline on a bounded corpus. The 1–4 GiB fixtures stay at E6-G.

**Why C19 fourth:** it is small and independent, but it must land before E6-G so the gate can prove no plugin is linked or loaded.

**E6-G last:** it consumes the four merged component surfaces and is the only work order allowed to claim E6-G PASS and freeze E6.

---

## 2. Branch and PR policy

1. Each component branches from the latest `h2-gates` **after its predecessor is merged green**. One PR against `h2-gates` per component. Squash/merge is a separate decision; do not self-merge.
2. **PR #32 is a prototype.** It is not merged as-is. C17 is extracted from `arena/9f2bebc8-marp` at `c1a0742` into a clean C17-only branch. After the C17 PR opens, close PR #32 with a note that its remaining C16/C18 work is superseded by the component work orders. Do not keep two integration branches alive.
3. A component PR contains only that component's source, tests, Makefile, workflow, evidence, manifest, and report. It does not contain later components' files.
4. No component edits frozen E1–E5 or H1–H4 surfaces. Additive E6-only headers are allowed. Any unavoidable frozen-surface change stops the component and produces a one-page errata proposal; it is never implemented unilaterally.
5. Each component has its own `engine/Makefile.cXX` and `.github/workflows/e6-cXX.yml`. The integrated `engine/Makefile.e6` and `e6-gate.yml` are assembled only at E6-G.
6. Component evidence is harness-generated, append-only, `--verify`-able, and regenerated to a temporary root and byte-diffed in CI. No hand-edited TSV values.
7. A component is complete only with a green CI run on the pushed head, committed evidence matching that run, a report, and an open PR. A local PASS without green CI is not closure.

---

## 3. Component boundaries

### C17 — CLASSIFY

- Pure `classify_atom(std::span<const u8>) -> u8`, exact §4.7 decision list, class numbering §4.8.
- Integer Q24.24 only; no floating point, locale, clock, environment, randomness, file name, extension, or media type.
- KAT: six 4 KiB payloads plus the two established larger witnesses (`PERIODIC_RESIDUAL`, `TOKEN_STREAM`), all pinned by SHA-256 in `corpus/E6/classify.tsv`; two runs must agree.
- The two 4 KiB attempts for classes 3 and 7 remain separately logged with their actual labels and `BLOCKED` verdicts; they are never relabeled or counted as KAT rows.
- The §12.3 amendment ships with C17, not with E6-G.
- C17 does **not** implement selection, planning, the pipeline, the wire, or plugins. It does not claim E6-G.

### C16 — SELECT

- `select(SelectionInput)`, `estimate_bits(Ir)`, bottom-up beam, candidate/atom/concat/repeat alternatives, exact re-verification, assembly, and final classification.
- Tree indexing handles leaves at `base(L) > 0`, a single-leaf large tree, empty input, and exact candidate-to-node alignment.
- Cost is exactly §4.3 with the parent §6.8 double count; it is an estimate, never a size.
- Ranking is `(cost_bits, tie_key)` with the full parent §7.4 tuple. "Canonical child ids" are content-addressed canonical identities, not Dag indices, pointers, or insertion order.
- **Tie-break rule:** implement the full seven structural fields first (kind, argc, content-addressed child ids, `a`, `b`, `morph`, `predictor_id`), including every node parameter that affects denotation (LFSR init/taps, affine coefficients, morph, predictor id). The observed equal-cost LFSR pair must resolve at those fields if the tuple is complete. If a genuinely distinct pair still ties through all seven, **stop** and write a one-page errata proposal for the final wire-byte component. Permitted proposals: (A) amend parent §7.4 to a named E2 canonical structural byte order, or (B) add an E3 size-only comparator behind the existing process boundary as a frozen-surface change. Not permitted: calling E3 `encode`, hashing a term, input order, Dag id, pointer value, or silently dropping a tied alternative. Keep the row `BLOCKED` until the errata is approved.
- The C16 component calls E3 `encoded_size` only, through the size adapter. It never calls `encode`, `decode`, or `validate`. The gate proves this with `nm -u`.
- C16 does **not** implement the `run` pipeline, threading, spill, plugins, or the integrated fixture gate. It does not claim E6-G.

### C18 — PLAN

- `run(Source&, Policy)` plus an additive `RunOptions` carrying `threads` and the memory cap; the normative signature keeps its deterministic default.
- Pipeline order is §5.3: provenance → segmentation → probes → discovery → selection → canonicalisation → classification → `Ir`.
- Parallel discovery uses a frozen index snapshot and a serial merge ordered by segment begin, then candidate key. Completion order is discarded.
- Output must be identical at 1 and 4 threads and across repeated runs.
- Atom payloads spill to unnamed temporary handles when the cap is reached; spill failure is `Io`, never a partial term. No named output file, no CLI, no MAU.
- C18 proves the pipeline on a bounded corpus (F00, F01, F09, and small generated cases). Large F02–F08/F10/F15 streaming and coverage belong to E6-G. It does not claim E6-G.

### C19 — PLUGIN

- Exact §5.4 `Plugin` interface; plugins disabled by default and in every gate run.
- No implementation, registration, `dlopen`/`dlsym`, loader, or linked plugin in the E6 library or any gate binary.
- A test-only implementation may exist in the test binary; it must enter the same verifier and cannot change the format, bypass verification, or alter `klass`.
- C19 does not claim E6-G.

### E6-G — integrated gate

- Runs only after C17, C16, C18, and C19 are merged green on `h2-gates`.
- Full F00–F10, F11/F12, F15; E3 and H3 round-trip; four byte-identical wires per fixture; F10 ratio; F02/F03/F04 size bounds; F02–F08 coverage; corrupted-candidate abort; tie-break; classification; plugin absence.
- Re-verifies the component evidence manifests rather than re-implementing the components.
- Only E6-G may state **E6-G PASS** and freeze E6.

---

## 4. What PR #32 contributes

| PR #32 artifact | destination |
|---|---|
| `include/mapr/e6/e6_classify.hpp`, `engine/src/e6/e6_classify.cpp`, `engine/src/e6g/classify_cases.*`, `engine/tests/e6/classify_test.cpp`, `corpus/E6/classify.tsv`, §12.3 amendment | **C17** (extract cleanly; drop C16 cost helpers from C17) |
| `include/mapr/e6/e6_select.hpp`, `engine/src/e6/e6_select.cpp`, `engine/tests/e6/selector_test.cpp`, `size_boundary.hpp` | **C16** (reference; tie-break must be completed) |
| `engine/src/e6/e6_plan.cpp`, process transport, corpus/fixture harness, `Makefile.e6`, `e6-gate.yml`, `REPORT/E6/E6-GATE-REPORT.md`, E6-G evidence | **C18/E6-G** (reference; do not merge as-is) |
| `include/mapr/e6/e6_plugin.hpp` | **C19** |

The prototype's `BLOCKED` proofs and CI run `47416118797` remain the historical record. They are not a component closure and are not E6-G evidence.

---

## 5. Handoff discipline

- The orchestrator issues one work order at a time, in the order above. The next work order starts only after the predecessor's PR is merged green.
- The implementer reports the new head SHA, the green CI run ID/URL, the evidence it regenerated, and any `BLOCKED` row. It never claims a later component or E6-G.
- If a component discovers a normative ambiguity, it records the narrowest reading, implements it, and keeps the affected row `BLOCKED` until the spec correction is approved. It does not change thresholds, precedence, class numbering, or the decision list to make a gate green.
