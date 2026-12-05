# C17 — CLASSIFY — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C17 `CLASSIFY` — the classification sub-component of **E6 SELECT** (MARP2-E6), closed first of the four component work orders. The classifier and the corrected §12.3 KAT are already proven in the E6 prototype.
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.
**Base:** the latest **`h2-gates`** head at or after `70ddfa3` (which contains `E6-DECOMPOSITION.md`, the E6-G work order, and the KAT follow-up). Do **not** branch from `master`.
**Depends on:** E1 (exact integer arithmetic), E2 (`BigInt` and integer helpers), E4 (`e4_probe.hpp` / `e4_segment.hpp` frozen entropy and log conventions, read-only). **C17 MUST NOT link E3, E5, E6 select/plan/plugin, E7, H3, or the integrated E6 harness.**
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses. Strict `-O2 -Wall -Wextra -Werror`.
**Required outcome:** C17 is complete only when its acceptance checklist is satisfied by a **green GitHub Actions CI run** with implementation, tests, harness-generated evidence/log/manifest, and report committed and pushed, **and a pull request against `h2-gates` is open**. Do not self-merge. C17 does **not** claim E6-G.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with `SPECS/COMPONENTS/e6-select/SPECS.md` §4.7–§4.8 and §12.3, implement it, and record the decision in the report.

> **Isolation:** C17 is classification only. It does not select, plan, encode, decode, validate wire, write a file, parse a command line, translate to MAU, or load a plugin. A C17 gate binary may read fixture bytes through `Source`; it may not link E3.

---

## 1. Mission

Implement `classify_atom(std::span<const std::uint8_t>) -> std::uint8_t` as the exact, pure, integer-only decision list of §4.7 over the class numbering of §4.8, and close the corrected 4 KiB KAT.

The classifier answers one question: what statistical class does this final atom payload carry? It is advisory to NEZITOR and never changes denotation, atom boundaries, ids, or order.

---

## 2. Normative requirements

1. **Surface:**
   ```cpp
   namespace marp::v2 {
   [[nodiscard]] std::uint8_t classify_atom(std::span<const std::uint8_t> payload);
   }
   ```
   Empty spans are not atoms; return `OPAQUE` (0) for them and document that E3 rejects empty atoms before classification. Classification is total on non-empty payloads.
2. **Decision list:** exactly §4.7, first match wins, in the order `SPARSE`, `OPAQUE`, `TEXTUAL`, `NUMERIC_PLANE`, `LOW_ENTROPY`, `CODE_LIKE`, `PERIODIC_RESIDUAL`, `TOKEN_STREAM`, `OPAQUE` fallback. Every threshold is an exact integer comparison in Q24.24; no decimal literal is evaluated at runtime.
3. **Class numbering:** exactly §4.8 — `OPAQUE=0`, `SPARSE=1`, `LOW_ENTROPY=2`, `PERIODIC_RESIDUAL=3`, `TEXTUAL=4`, `NUMERIC_PLANE=5`, `CODE_LIKE=6`, `TOKEN_STREAM=7`.
4. **Statistics:** `H0`, `H1`, `H2`, `zero`, `printable`, `diversity`, `skew`, `stride_gain`, `repeat16`, and `period` exactly as §4.7, using E1 exact arithmetic and the frozen E4 log/count conventions. H2 uses E4's sampling rule above 2 MiB. No floating point, locale, clock, environment, randomness, file name, extension, or media type may influence a label.
5. **Purity:** a second call on the same payload returns the same label. Invocation order, hash-map iteration order, and address values cannot influence the result.
6. **Final-position rule:** classification runs after final canonicalisation on final atom payloads. A provisional class used during selection is discarded. C17 provides the function; E6-G enforces the position.
7. **No plugin:** C17 does not include, instantiate, register, or load a plugin. Do not include `e6_plugin.hpp` in the C17 library or tests.

---

## 3. What to extract from the prototype (and what not to)

PR #32 (`arena/9f2bebc8-marp` at `c1a0742`) contains a working classifier. Extract only:

```text
include/mapr/e6/e6_classify.hpp
engine/src/e6/e6_classify.cpp
engine/src/e6g/classify_cases.hpp
engine/src/e6g/classify_cases.cpp
engine/tests/e6/classify_test.cpp
specs_and_reports/v2/corpus/E6/classify.tsv
```

Also extract the `§12.3 amendment — C-KAT payload lengths` text from `SPECS/COMPONENTS/e6-select/SPECS.md` and the matching KAT wording update in `MARP/SPECS/COMPONENTS/e6-select/E6-GATE-PROMPT.md` §7.

Do **not** extract:

- `engine/src/e6/size_boundary.hpp`, `engine/src/e6/e6_select.cpp`, `engine/src/e6/e6_plan.cpp`, `engine/src/e6g/preflight.cpp`, `engine/src/e6g/corpus.cpp`, `engine/src/e6g/fixture_checks.cpp`, `engine/src/e6g/ir_transport.*`, `engine/src/e6g/process_transport.*`, `engine/src/e6g/wire_worker.cpp`, `engine/Makefile.e6`, `.github/workflows/e6-gate.yml`.
- Any cost helper (`e6_detail::atom_estimate`), selector, plan, plugin loader, or integrated evidence.

The prototype's `e6_classify.cpp` currently includes `size_boundary.hpp` and defines `e6_detail::atom_estimate`. **Remove both from C17.** `atom_estimate` is C16's cost helper; C16 reintroduces it. C17's translation unit includes only its own header, the standard library, and frozen E4 headers it actually uses.

If a helper is genuinely shared, put it in a C17-only header under `include/mapr/e6/` and document it. Do not copy the selector's private headers.

---

## 4. KAT and evidence

### 4.1 Official KAT

Eight official rows in `specs_and_reports/v2/corpus/E6/classify.tsv`:

| id | length | intended class |
|---|---|---|
| `C-KAT-0` | 4096 | `OPAQUE` (0) |
| `C-KAT-1` | 4096 | `SPARSE` (1) |
| `C-KAT-2` | 4096 | `LOW_ENTROPY` (2) |
| `C-KAT-4` | 4096 | `TEXTUAL` (4) |
| `C-KAT-5` | 4096 | `NUMERIC_PLANE` (5) |
| `C-KAT-6` | 4096 | `CODE_LIKE` (6) |
| `extended-3` | 1,011,472 | `PERIODIC_RESIDUAL` (3) |
| `extended-7` | 781,472 | `TOKEN_STREAM` (7) |

Use the exact payloads and SHA-256 values already established in the prototype:

- `extended-3` — `d18670db08aac9292e230af1345b3b17dfee748004ee73b250bb9f7ad49ceea7`
- `extended-7` — `0ec81396ebc0523048b78ff5480824bd7f12c4b0b6e5571f518be5f2de7b34b1`

Both are below `kAtomMax = 1 MiB`. The KAT is a witness set, not a claim of a global minimum.

`classify.tsv` columns: `id`, `length`, `sha256`, `intended_class`, `actual_class`, `verdict`. All eight official rows must be `PASS`; an intended/actual disagreement is a specification defect to resolve before the gate run, never by changing the verdict or the decision list.

### 4.2 The 4 KiB defect

The 4 KiB attempts for classes 3 and 7 cannot occur and must be retained separately, never relabeled and never counted as official KAT rows:

- `C-KAT-3` (4096 bytes, SHA-256 `ddf917c77b299a388a4dc3654a341e69f1cd723017b4aa8bb8e8ae84541dd24e`, intended 3, actual 6).
- `C-KAT-7` (4096 bytes, SHA-256 `54ff04c7f749ac77237d20c61ec59fb18d66e81c4f235c80394daa29689385af`, intended 7, actual 6).

Record them in `logs/C17-CLASSIFY.log` under a `4KiB-defect` section with `BLOCKED` verdicts. The proof is the cyclic-trigram bound and the earlier `CODE_LIKE` repeat rule; restate it in the report. Do not change thresholds, precedence, numbering, or the decision list.

### 4.3 Repeat and purity

- Classify every official payload twice; record `label_first`, `label_second`, and the exact integer statistics (`H1_q24`, `H2_q24`, `repeat16_q24`, plus any other statistic the gate records) in `logs/C17-CLASSIFY-repeat.log`.
- Classify the eight payloads in a second, reversed order; labels must be unchanged.
- Re-run the whole gate to a temporary root; every evidence byte must be identical.

### 4.4 Gate evidence

Write these from the gate process, never by hand:

```text
specs_and_reports/v2/gates/C17-CLASSIFY.tsv
specs_and_reports/v2/logs/C17-CLASSIFY.log
specs_and_reports/v2/logs/C17-CLASSIFY-repeat.log
specs_and_reports/v2/corpus/E6/classify.tsv
specs_and_reports/v2/evidence/C17/SHA256SUMS
REPORT/E6/C17-CLASSIFY-REPORT.md
```

`C17-CLASSIFY.tsv` columns:

```text
id  length  sha256  intended_class  actual_class  run1  run2  verdict  log
```

`SHA256SUMS` hashes every evidence/log/corpus/report file the gate writes and every C17 source file that determines the result. The gate supports `--verify` (re-hash committed evidence) and `--out-root` (write a repeat run to a temporary root). CI regenerates and byte-diffs every artifact.

---

## 5. Build and CI

- Add `engine/Makefile.c17` (isolated). It builds only the frozen E1/E2/E4 objects C17 needs, `engine/src/e6/e6_classify.cpp`, `engine/src/e6g/classify_cases.cpp`, and `engine/src/e6g/c17_gate.cpp`. It builds `bin/e6_test` (or `bin/c17_test`) and `bin/c17_gate`.
- Add `.github/workflows/e6-c17.yml`, named `MARP E6 C17 CLASSIFY CI`. It runs on push to `h2-gates`/`arena/**`, pull requests, and `workflow_dispatch`.
- The workflow must:
  1. **Source-level isolation:** reject E3/E5/E6 select/plan/plugin/E7 includes, harness oracle includes, and Stage 1/2 includes in the C17 library; reject `encode`, `decode`, `validate`, `dlopen`, `dlsym`, `Plugin`, `select`, `run`, `estimate_bits` tokens in the C17 library.
  2. **No floating point:** reject `double`/`float` and decimal literals in the C17 library.
  3. **No environment:** reject clock, locale, filesystem, fstream, iostream (library), random, `getenv`, `getpid`, extension/filename/path access in the C17 library.
  4. **Build** with `-O2 -Wall -Wextra -Werror`. No warnings.
  5. **Unit tests:** `bin/c17_test` (or `bin/e6_test`) covers the decision list, class numbering, empty span, threshold boundaries, purity, and the eight KAT rows.
  6. **Gate:** `bin/c17_gate --out-root "$RUNNER_TEMP/c17"`; require exit 0 and all eight official rows `PASS`.
  7. **Verify:** `bin/c17_gate --verify`; require exit 0.
  8. **Repeat-diff:** run the gate again to a second temporary root; `diff -ru` the two roots; require identical bytes.
  9. **Sanitizers:** build and run the unit/KAT suite under ASan+UBSan; no findings.
  10. **Earlier manifests:** verify the committed E0/E1, E2, E3, E4, E5, and H3 evidence manifests that the base already carries; do not regenerate or alter them.
- Timeout: 10 minutes. No build artifacts committed.

---

## 6. Spec correction

The §12.3 amendment is part of this PR. It must state:

> Six KAT payloads are exactly 4 KiB. `PERIODIC_RESIDUAL` and `TOKEN_STREAM` use the smallest deterministic witness established for the intended class, capped at `kAtomMax` (1 MiB), because the 4 KiB order-2 entropy bound makes those two labels unreachable at 4 KiB. The gate records the exact length, SHA-256, intended label, actual label, and verdict for each of the eight official payloads. The 4 KiB attempts are retained separately as `BLOCKED` defect evidence and are never relabeled. Thresholds, precedence, class numbering, and the decision list are unchanged.

Update the E6-G work order's KAT paragraph to match. Do not silently edit the table; keep the amendment subsection.

---

## 7. Deliverables

```text
include/mapr/e6/e6_classify.hpp
engine/src/e6/e6_classify.cpp
engine/src/e6g/classify_cases.hpp
engine/src/e6g/classify_cases.cpp
engine/src/e6g/c17_gate.cpp
engine/tests/e6/classify_test.cpp
engine/Makefile.c17
.github/workflows/e6-c17.yml
specs_and_reports/v2/gates/C17-CLASSIFY.tsv
specs_and_reports/v2/logs/C17-CLASSIFY.log
specs_and_reports/v2/logs/C17-CLASSIFY-repeat.log
specs_and_reports/v2/corpus/E6/classify.tsv
specs_and_reports/v2/evidence/C17/SHA256SUMS
REPORT/E6/C17-CLASSIFY-REPORT.md
```

Strict flags. No build artifacts. No selector/plan/plugin/preflight files.

---

## 8. Report (`REPORT/E6/C17-CLASSIFY-REPORT.md`)

Include:

1. Environment, base branch, head SHA, authoritative CI run ID and URL.
2. Files added/changed; what was extracted from PR #32 and what was deliberately left behind.
3. The decision list, class numbering, exact statistic definitions, and the E4 conventions used.
4. The KAT table with exact lengths and SHA-256; the two extended witnesses; the 4 KiB defect table with actual labels and `BLOCKED` verdicts; the trigram proof.
5. Purity/repeat results; reversed-order result.
6. Isolation confirmations: no E3/E5/select/plan/plugin/E7 linkage, no floating point, no environment/file-name access.
7. Limitations and handoff: C17 does not select, plan, encode, or claim E6-G. C16 selects and reintroduces the cost helper.
8. Evidence manifest summary and the exact verdict: **C17 complete** or **C17 BLOCKED/FAIL** with reasons.

---

## 9. Acceptance checklist (green in CI)

- [ ] `classify_atom` implements §4.7 exactly; class numbering §4.8; integer-only.
- [ ] Empty span returns `OPAQUE` and is documented as outside the atom domain.
- [ ] Eight official KAT rows pass with exact lengths and SHA-256; six 4 KiB, two witnesses.
- [ ] The 4 KiB attempts for classes 3 and 7 are separately logged with actual labels and `BLOCKED`, never relabeled.
- [ ] Two runs and reversed-order classification agree; statistics recorded.
- [ ] §12.3 amendment and the E6-G work-order KAT text are committed.
- [ ] C17 library links only E1/E2/E4 helpers it needs; no E3/E5/select/plan/plugin/E7.
- [ ] No floating point, environment, clock, locale, randomness, file-name, or media-type use.
- [ ] Build is warning-free; tests pass; ASan/UBSan clean.
- [ ] Evidence is gate-written, `--verify`-able, and repeat-diff clean.
- [ ] Earlier evidence manifests unchanged and green.
- [ ] Report committed with the exact CI run and a clear **C17 complete** verdict.
- [ ] Pull request opened against `h2-gates`; not self-merged.

---

## 10. Open the pull request

After the final green CI run, with every evidence/log/corpus/manifest/report file committed and pushed:

```bash
gh auth switch --user nexuss0781
git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "C17 CLASSIFY: decision list, KAT amendment, evidence" \
  --body-file REPORT/E6/C17-CLASSIFY-REPORT.md
```

Rules:

- Base is `h2-gates`, never `master`.
- The PR body links the authoritative green CI run and states that the committed evidence matches it.
- If a PR for this branch already exists, push and edit it instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review.
- Record the PR URL in the report and the final message.

**C17 is complete only when the checklist is satisfied by green CI with committed evidence and the PR is open. C16 SELECT starts from the merged C17 head.**
