# E5-G-CORRECTION — §12.3 corpus conformance — End-to-End Prompt (Local-first, CI-validated)

**Work item:** E5-G-CORRECTION, a narrow conformance fix to the merged **E5-G** code. This is not a new gate and not a new component. It corrects two places where the E5-G corpus contradicts the normative §12.3 table.  
**Repository/workspace:** You have the full MARP project workspace. Work inside it.  
**Base:** Start from the current **`h2-gates`** head (at least `85cd870`, which contains the merged E5-G code from PR #29). PR #29 is **merged**; create a new correction branch from `h2-gates` and open a **new** pull request against `h2-gates`. Do not branch from an older commit.  
**Depends on (frozen/required):** E1, E2, E4; C12 (including C12-FIX), C13, C14, C15; H3 oracle. **E5 MUST NOT link E3, E6, E7.**  
**Language:** C++20 only. No Python. No third-party libraries beyond what the project already uses.  
**Required outcome:** The E5-G corpus matches §12.3 for `S-RANDCO` and `S-TRAP`; the gate proves that conformance with harness-generated rows; all evidence, corpora, manifests, and the report are regenerated from the corrected corpus; CI is green with committed evidence; a new PR is opened against `h2-gates`.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **This is a corpus-conformance fix, not a redesign.** Do not change E5 semantics, the ledger, region policy, C12–C15, the `discover` API, candidate ordering, or the gate condition. Only the two corpus constructions and the evidence that proves them change.

---

## 1. The nonconformances (confirmed)

`SPECS/COMPONENTS/e5-structure/SPECS.md` §12.3 is normative:

| id | required contents | required size |
|---|---|---|
| `S-RANDCO` | zero / **text** / gradient / random quarters | 4 MiB |
| `S-TRAP` | five traps: periodic with one mismatch; affine with one bad byte; LFSR prefix plus mutation; near-duplicate shifted by one byte; repeated 16-byte block with a single break | **5 × 1 MiB** |

The current `engine/src/e5g/e5g_corpus.cpp` instead builds:

1. **`S-RANDCO`** as zero / **gradient** / **counter** / random (the `counter` quarter replaced the required `text` quarter). See `make_randco()`.
   - Current: `out = { zero 1 MiB, ramp(5,1) 1 MiB, ramp(9,11) 1 MiB, splitmix 1 MiB }`.
   - Required: `out = { zero 1 MiB, printable text 1 MiB, gradient 1 MiB, random 1 MiB }`, in that order.
2. **`S-TRAP`** traps 1–3 are built from the 4 MiB structured fixtures (`make_tile()`, `make_count()`, `make_lfsr()`), so the traps are 4 MiB each; only traps 4–5 are 1 MiB. The table requires all five traps to be 1 MiB. See `make_traps()`.
   - Current sizes: 4 MiB, 4 MiB, 4 MiB, 1 MiB, 1 MiB.
   - Required sizes: 1 MiB × 5, with the same five defect shapes.

The gate currently records the wrong corpus as its own authority, so its `PASS` is not a §12.3 `PASS` even though the substantive candidate checks are strong. This correction makes the corpus match the table and makes the gate prove it.

**Readings that are accepted and must not change:**

- **C2 (regions):** E4 leaves refined on a 64 KiB grid, as currently implemented and documented. Do not change it in this correction.
- **C3 (`S-CODED`):** the order-0-maximal 1 MiB byte string is accepted as the reading of “already entropy-coded bytes (compressed output)”, because the spec does not mandate a codec. Do not change the fixture; keep the reading in the report.
- **D6 (ledger):** the stated explicit run ledger is accepted; §4.3 defines defaults, not a mandatory gate budget, and §12.4 step 3 fixes effort 5, which the gate uses. Do not change the ledger.

---

## 2. Required corpus construction

### 2.1 `S-RANDCO`

Build exactly four 1 MiB quarters in this order:

1. zero: all `0x00`;
2. text: the same deterministic `printable_text(1 MiB, seed)` helper used by `S-MIX`, with a fixed recorded seed;
3. gradient: `ramp(1 MiB, start, 1)` — affine step 1, with a fixed recorded start;
4. random: `splitmix_bytes(1 MiB, seed)` with a fixed recorded seed.

The fixture remains 4 MiB and is an **uncovered** family (zero-false-candidate only). Record the exact construction constants in the report and, where the gate already records per-fixture construction notes, keep them consistent.

### 2.2 `S-TRAP`

Build exactly five fixtures, each **1 048 576 bytes**, with the same five shapes:

1. `S-TRAP-TILE` — periodic with one mismatch: a 1 MiB prefix of the 4 KiB repeated tile (256 tile repetitions), then flip exactly one byte inside the 1 MiB range. Choose a fixed offset such as `500 * 1024 + 17`, not an offset above 1 MiB.
2. `S-TRAP-AFFINE` — affine with one bad byte: a 1 MiB prefix of the step-3 counter, then flip exactly one byte inside the 1 MiB range (the existing `513 * 1024 + 7` offset is already inside 1 MiB and may stay).
3. `S-TRAP-LFSR` — LFSR prefix plus mutation: a 1 MiB prefix of the pinned LFSR stream, then flip exactly one byte inside the 1 MiB range (the existing `700 * 1024 + 123` offset is already inside 1 MiB and may stay).
4. `S-TRAP-SHIFT` — near-duplicate shifted by one byte: unchanged 1 MiB construction.
5. `S-TRAP-BLOCK16` — repeated 16-byte block with a single break: unchanged 1 MiB construction.

Truncating the first three structured fixtures to 1 MiB preserves the defect shape: the tile and counter remain periodic/affine over the prefix, and the LFSR prefix remains the pinned stream. The mutation must be the only defect.

### 2.3 Gate proof of conformance

Add harness-generated rows to `E5-G.tsv` (do not hand-write the TSV) that make §12.3 conformance measurable:

- **`corpus.size`** — for every fixture, expected §12.3 size vs actual length. This must include all five `S-TRAP-*` rows at `1048576` and `S-RANDCO` at `4194304`.
- **`corpus.randco.quarters`** — one row proving the four 1 MiB quarters are, in order, zero, printable text, gradient step 1, and the seeded random quarter. Check structural properties independent of the construction function where possible: quarter 0 all zero; every byte of quarter 1 printable; quarter 2 satisfies `q[i+1] == q[i] + 1 (mod 256)`; quarter 3 is the recorded seeded random quarter and is not equal to any of the other three. Record the quarter SHAs in the row's `actual` or `log` field.
- **`corpus.trap.sizes`** — one row proving all five traps are exactly 1 MiB.
- **`corpus.trap.defects`** — one row proving each of traps 1–3 differs from its 1 MiB base in exactly one byte, and traps 4–5 keep their documented single-defect shape (a count of differing bytes, or a recorded construction property that is checkable from the bytes).

Keep the existing `corpus.regions` partition proof. Update its expected region counts: a 1 MiB trap now has 16 regions at the 64 KiB plate size, not 64.

The rows must be generated by `engine/src/e5g/e5g_gate.cpp` (or the corpus/verify helpers it calls), with the same eight-column TSV schema, and must be `PASS` only when the property holds. Add a deliberate negative unit check in the gate's own test path if the gate has one; otherwise the row construction itself must fail the gate when the property is violated.

---

## 3. Regenerate, do not hand-edit

After the corpus change, regenerate all of the following from the gate binary:

```text
specs_and_reports/v2/corpus/E5/corpus.tsv
specs_and_reports/v2/corpus/E5/candidates.tsv
specs_and_reports/v2/corpus/E5/coverage.tsv
specs_and_reports/v2/gates/E5-G.tsv
specs_and_reports/v2/logs/E5-G.log
specs_and_reports/v2/logs/E5-G-verify.log
specs_and_reports/v2/evidence/E5/SHA256SUMS
REPORT/E5/E5-GATE-REPORT.md
REPORT/E5/E5-GATE-STATUS.md
```

Requirements:

- `e5g_gate --verify` passes.
- `sha256sum -c specs_and_reports/v2/evidence/E5/SHA256SUMS` passes.
- The authoritative workflow's regenerate-and-diff step proves the committed evidence is byte-identical to CI output.
- No hand-edited TSV, log, corpus, or manifest value.
- The report's hard-coded numbers must be updated from the new outputs, including at least:
  - total corpus bytes and row count;
  - `E5-G.tsv` row count (it will grow with the new conformance rows);
  - candidate total and the per-family distribution in §7;
  - grammar verified/capped counts in §7;
  - `corpus.regions` counts for the resized traps;
  - any `S-TRAP` candidate counts in §5/§7/§9.
- Replace the **C1** reading in §6 with a short **C1 — conformance** note: `S-RANDCO` now matches §12.3 exactly (zero/text/gradient/random), and the gate proves it. Keep C2, C3, and D6 as accepted readings with their existing justifications; do not renumber them unless necessary.
- State explicitly in the report that the previous E5-G evidence was superseded because its corpus did not match §12.3, and that this correction changes only the corpus and the conformance rows. Do not claim the old numbers.
- Replace `REPORT/E5/E5-GATE-STATUS.md` with a **PASS / FROZEN** record naming the new authoritative run, the corrected corpus SHAs, and the fact that this correction supersedes the provisional merge `85cd870`.

---

## 4. Non-regression and boundaries

- Do **not** change `engine/src/e5/e5_grammar.cpp`, `e5_transform.cpp`, `e5_generate.cpp`, `e5_index.cpp`, or `e5_discover.cpp`.
- Do **not** change C12/C13/C14/C15 source, evidence, manifests, or reports.
- Do **not** change E1/E2/E4 frozen surfaces.
- Do **not** change the ledger, region policy (C2), `S-CODED` (C3), candidate ordering, or the `discover` API.
- No E3/E6/E7 linkage; no selection, `klass`, wire, or MAU code.
- Strict build: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`.
- Run `make -f Makefile.e5 e5-check`, the isolation target, the ASan/UBSan target, and the deterministic 1-vs-4 / two-run comparisons.
- Confirm every prior evidence manifest still verifies, including C12, C13, C14, C15, E1–E4, E2-G, E3-G, E4-G, H1, H3, H4.

---

## 5. Files you may change

Expected:

```text
engine/src/e5g/e5g_corpus.cpp
engine/src/e5g/e5g_corpus.hpp          (construction notes/constants only, if needed)
engine/src/e5g/e5g_gate.cpp            (new conformance rows only)
engine/src/e5g/e5g_verify.cpp          (new conformance checks only, if that is where they belong)
REPORT/E5/E5-GATE-REPORT.md
specs_and_reports/v2/corpus/E5/corpus.tsv
specs_and_reports/v2/corpus/E5/candidates.tsv
specs_and_reports/v2/corpus/E5/coverage.tsv
specs_and_reports/v2/gates/E5-G.tsv
specs_and_reports/v2/logs/E5-G.log
specs_and_reports/v2/logs/E5-G-verify.log
specs_and_reports/v2/evidence/E5/SHA256SUMS
REPORT/E5/E5-GATE-REPORT.md
REPORT/E5/E5-GATE-STATUS.md
```

Do not change `.github/workflows/e5-gate.yml` unless a new evidence file must be added to the manifest step; if so, keep the change minimal and document it.

No build artifacts committed.

---

## 6. Acceptance checklist (green in CI)

- [ ] `S-RANDCO` is exactly zero/text/gradient/random quarters, 4 MiB total.
- [ ] `S-TRAP` is exactly five 1 MiB fixtures with the five required shapes, each with its single defect inside 1 MiB.
- [ ] New `corpus.size`, `corpus.randco.quarters`, `corpus.trap.sizes`, and `corpus.trap.defects` rows are harness-generated and `PASS`.
- [ ] `corpus.regions` reflects 16 regions per 1 MiB trap and still proves the partition for every fixture.
- [ ] All previous substantive checks still pass: 91 625-style candidate verification is recomputed (not reused), zero false candidates, all eight structured families at 100 %, 1-vs-4 and two-run identity, tiny-budget behaviour, every family exercised or structurally excused.
- [ ] `e5g_gate --verify` passes; manifest verifies; CI regenerate + diff is clean.
- [ ] The report is regenerated with the new numbers, replaces C1 with conformance, and explicitly supersedes the old evidence.
- [ ] Strict build, sanitizers, isolation, and all prior manifests pass.
- [ ] No C12–C15/E1/E2/E4 changes; no E3/E6/E7, selection, `klass`, or wire.
- [ ] `REPORT/E5/E5-GATE-STATUS.md` is updated from **PROVISIONAL** to **PASS / FROZEN**, naming the authoritative run and corrected corpus SHAs.
- [ ] New PR opened against `h2-gates`; URL and authoritative green CI run recorded.

---

## 7. Open the correction pull request (mandatory)

PR #29 is **merged**. Do not push to `arena/0fa4ab00-marp` and do not try to
reopen #29. Create a new branch from the current `h2-gates` head and open a new
pull request against `h2-gates`:

```bash
gh auth switch --user nexuss0781

git fetch origin h2-gates
git checkout -b "e5g-corpus-fix" origin/h2-gates

# ... implement, regenerate evidence, run the gate locally ...

git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "E5-G: §12.3 corpus conformance (S-RANDCO / S-TRAP)" \
  --body-file REPORT/E5/E5-GATE-REPORT.md
```

Rules:

- Base MUST be `h2-gates`, never `master`.
- The PR body must link the **new authoritative green CI run ID and URL** and state that the committed evidence/corpora/logs/manifest/report match that run.
- The PR must state that it supersedes the provisional E5-G evidence merged in `85cd870` and updates `REPORT/E5/E5-GATE-STATUS.md` to PASS/FROZEN.
- Do not self-merge. Leave the PR open for review.
- Record the PR URL and the CI run in `REPORT/E5/E5-GATE-REPORT.md` and your final message.

**Work until the corrected corpus, regenerated evidence, green CI, and the new PR against `h2-gates` exist — or a genuine blocker is proven and documented.**

---

## 8. Known unrelated CI flake (do not fix here)

The C10 job on PR #29 push run `47288352542` failed with `required check group missing from the C10 evidence: c10.tree.containment`. This is a pre-existing SIGPIPE/`pipefail` race in the C10 workflow's `cut -f1 "$TSV" | grep -qx` check, not an E5-G failure: the same head `e3ba138` passed the full C10 job on PR run `47288359499`. Do not change C10 in this correction. If C10 flakes again, rerun that job; record it as a known flake in your final message, not as an E5-G failure.
