# E6-G follow-up — accept the 4 KiB KAT defect, amend the spec, complete E6

> **Superseded for execution.** This monolithic follow-up is retained as historical context. E6 is now executed as four component work orders plus the integrated gate; see `E6-DECOMPOSITION.md`, `C17-CLASSIFY-PROMPT.md`, `C16-SELECT-PROMPT.md`, `C18-PLAN-PROMPT.md`, `C19-PLUGIN-PROMPT.md`, and the updated `E6-GATE-PROMPT.md`. The KAT/spec correction in §1–§3 below is closed by C17.

**Work item:** Follow-up to the E6 preflight on `arena/9f2bebc8-marp` at `ebfbb02` (CI run `47402146134`).
**Repository:** `nexuss0781/MARP`. **Base:** `h2-gates` at `ea26fc9` (E6-G work order) or later. **Branch:** `arena/9f2bebc8-marp`.
**Status:** E6-G **BLOCKED**; no integrated fixture run; no PASS PR. The 4 KiB classification KAT defect is **accepted as a specification defect**. Do not change the classifier thresholds, precedence, class numbering, or the decision list.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Continue on the same branch. Do not self-merge. If the spec is ambiguous, choose the narrowest interpretation consistent with this follow-up and the normative E6 spec, and record it.

---

## 1. What is accepted (do not re-litigate)

The 4 KiB KAT cannot exercise `PERIODIC_RESIDUAL` (3) or `TOKEN_STREAM` (7):

- For any 4096-byte payload, the cyclic trigram bound gives `3 · H(X3 | X1,X2) <= H(X1,X2,X3) <= log2(4096) = 12`, so the cyclic order-2 entropy is at most 4 bits. E4's linear H2 omits two positions and is at most `4 · 4096 / 4094 ≈ 4.002` bits; the Q24.24 implementation stays strictly below 6.
- `CODE_LIKE` requires `H2_q24 <= 6 · 2^24` and `repeat16_q24 · 20 >= 2^24` (5 %).
- `PERIODIC_RESIDUAL` requires `repeat16_q24 >= 2^22` (25 %); `TOKEN_STREAM` requires `repeat16_q24 · 10 >= 2^24` (10 %). Both imply the 5 % repeat condition.
- Therefore every 4 KiB payload eligible for 3 or 7 is admitted earlier by `CODE_LIKE` or by an earlier rule. This is a **specification defect in the 4 KiB KAT**, not a classifier bug.

Keep the proof and the exact integer verification in the report. Do **not** relabel the 4 KiB attempts, change thresholds, reorder the decision list, or call the 4 KiB rows PASS.

---

## 2. Normative spec correction (least invasive)

Amend `SPECS/COMPONENTS/e6-select/SPECS.md` §12.3 (and any traceability note) to read, in substance:

> The classification KAT has eight payloads, one per intended class, each pinned by SHA-256 in `classify.tsv`. Six payloads are exactly 4 KiB. `PERIODIC_RESIDUAL` and `TOKEN_STREAM` use the smallest deterministic payload that exercises the intended class, at most `kAtomMax` (1 MiB), because the 4 KiB order-2 entropy bound makes those two labels unreachable at 4 KiB. The gate records the exact length and SHA-256 of every payload. The 4 KiB attempts for those two classes are retained as `BLOCKED` defect evidence and are never relabeled. Thresholds, precedence, class numbering, and the decision list are unchanged.

Rules:

- Add a short **errata/amendment** subsection to the E6 spec stating the proof and the exception; do not silently edit the table.
- Update `MARP/SPECS/COMPONENTS/e6-select/E6-GATE-PROMPT.md` §5.2/§10/§15 to match, so the work order and the spec agree.
- The spec correction is part of this work. If the project requires a separate spec PR, open one against `h2-gates` first; after it merges, rebase the E6 branch and continue. Do not claim E6-G PASS before the correction is in the base.

---

## 3. KAT implementation

- Promote the deterministic extended witnesses already in `E6-G-classify.log` to the official KAT payloads for classes 3 and 7:
  - `extended-3`: 1,011,472 bytes, SHA-256 `d18670db08aac9292e230af1345b3b17dfee748004ee73b250bb9f7ad49ceea7`, labels 3/3.
  - `extended-7`: 781,472 bytes, SHA-256 `0ec81396ebc0523048b78ff5480824bd7f12c4b0b6e5571f518be5f2de7b34b1`, labels 7/7.
  Both are below `kAtomMax = 1 MiB`. If you construct smaller payloads that still exercise the labels, record their construction and hashes; do not use a payload above 1 MiB.
- `corpus/E6/classify.tsv` has eight official KAT rows: six 4 KiB, two larger. Record `id`, exact length, SHA-256, intended class, actual class, verdict. All eight classes must be present; labels must be deterministic on a second run.
- Keep the two 4 KiB attempts in a separate defect table/log (e.g., `E6-G-classify.log` section `4KiB-defect`) with their actual labels and `BLOCKED` verdict. They are evidence of the spec defect, not official KAT rows.
- The gate's `E6-G.tsv` must not contain a `BLOCKED` row for the corrected KAT; if any KAT row fails, the gate fails.

---

## 4. Complete C16 SELECT

Implement C16 per E6 §4.1–§4.5, §5.1–§5.2:

- Tree indexing from the E4 pre-order tree; leaves may be at `base(L) > 0` (65 MiB → 6, 1 GiB → 7, 4 GiB → 8); never assume level 0; handle the single-leaf large-input tree and the empty input (`Empty`, not an empty atom).
- Selectable candidates only when `candidate.where` equals the node interval exactly.
- Alternatives: candidate, atom (split above `kAtomMax` into 1 MiB atoms under `Concat`), concat of children's best, repeat when all children are structurally identical and the length is an exact multiple.
- Exact re-verification of every alternative: `check_well_formed`, `check_canonical`, `ℓ(t) = node length`, `eval_stream(t) = source[node]`; a failure is `Invalid`, never a silently dropped candidate.
- Cost: `8·encoded_size(canon(T)) + Σ atom_bits + Σ model_bits`; implement the parent §6.8 double count; provisional class may be `classify_atom`; memoise by `canonical_key`.
- Ranking `(cost_bits, tie_key)` with the exact parent §7.4 key; first `beam_width` distinct keys; duplicates collapsed before ranking.
- Assembly: `canon(root)`, re-verify denotation, assign final `klass`, `check_canonical`, return `Ir`.
- Tests: tie-break in both input orders, corrupted candidate returns `Invalid` with no root, empty input, large-base tree, cost double count, beam dedup, non-canonical alternative rejection.

---

## 5. Complete C18 PLAN

Implement C18 per E6 §5.3, §5.5, §11:

- Pipeline order: provenance → segmentation → probes → discovery → selection → canonicalisation → classification → `Ir`.
- Additive `RunOptions`/overload carrying `threads` and the memory cap; the normative `run(Source&, const Policy&)` keeps its signature and is deterministic.
- Parallel discovery with a frozen index snapshot and a serial merge ordered by segment begin, then candidate key; completion order discarded.
- Output identical at 1 and 4 threads and across repeated runs.
- Streaming: provenance/segmentation/discovery/encode/decode must not materialise a multi-GiB input. Atom payloads may spill to unnamed temporary handles, deleted on exit; spill failure is `Io`; no named output file, no CLI, no MAU.
- Memory bounded by the policy; record RSS/throughput as report rows only.

---

## 6. Complete the integrated E6-G gate

Implement the full E6-G procedure from the work order (§10) and the E6 spec §12.4:

- Fixtures F00–F10, F15 generated deterministically; `corpus/E6/corpus.tsv` with id, length, SHA-256.
- F11/F12: register the committed pair from the work order §5.2 (`specs_and_reports/v2/W-V1/test_1mb.mapr` via `--real`; a committed deterministic zlib stream via `--coded`) or external supplied paths; record exact paths/SHA-256. If neither is available, the real-bytes rows are `BLOCKED` and the gate is `BLOCKED`, never PASS. State exactly what F11/F12 are; do not claim PDF/video/zip coverage.
- Four runs per fixture: effort 5, threads 1 twice and 4 twice; all four wires byte-identical.
- Decode with E3 and H3; compare bytes and SHA-256; record input/wire bytes, ratio, exit codes, RSS.
- F10 `wire · 1000 <= input · 1005`; F02/F03 `wire <= 1 048 576`; F04 `wire <= 8 388 608`.
- Coverage §4.5 on the canonical decoded `Ir` for F02–F08: `covered · 1000 >= 999 · L`; record `covered`, `L`, `coverage_q24`, `stored_atom_bytes`, `uncovered_output_bytes`.
- Corrupted-candidate injection: `select` returns `Invalid` and no root.
- Tie-break: equal-cost alternatives in both input orders; §7.4 winner; permuted child order where semantics allow.
- Classification: corrected KAT, every final atom, deterministic labels, all eight classes.
- Plugin check: no plugin loaded, registered, or linked into the gate; default path uses none.
- Evidence/logs/corpora/manifests/report written by the gate; `--verify`; repeat run to a temp root and byte-identical diff; no hand-edited values.
- Keep the gate `BLOCKED` until the spec correction is merged and every substantive row is `PASS`. A `BLOCKED` F11/F12 row means the gate is `BLOCKED`, not PASS.

Large-fixture execution: use deterministic virtual sources and streaming; do not require 4 GiB RSS; store at most one reference wire per fixture and stream-compare the others; delete temp files between fixtures; if the CI host cannot complete a fixture within the declared bound, record that row `BLOCKED` and the gate `BLOCKED`.

---

## 7. Resolve the E3/E4 `Source` collision — ODR-safe

The frozen E3 header defines `marp::v2::Source` as `u64 size()` + `bool read(u64, span<u8>)`; the frozen E4 header defines `marp::v2::Source` as `BigInt size()` + `MeasureCode read(const BigInt&, span<u8>)`. Both headers in one translation unit fail to compile; separate translation units in one binary are **not** ODR-safe, as the report already says.

Required:

- Do not include `e3_wire.hpp` and `e4_measure.hpp` in the same translation unit or link both definitions into one binary.
- **Recommended ODR-safe boundary:** two executables.
  - `e6g_component`: links E1/E2/E4/E5/E6 only; runs `run` and writes a **gate-internal `Ir` serialization** (atoms: length, SHA-256, payload; nodes: kind, args, params, length; root; total length) to a temp file.
  - `e6g_wire`: links E1/E2/E3 only; reads the serialization, calls E3 `encode`/`decode`/`validate` (and H3), and writes the wire/verification result.
  - `e6g_gate` driver: orchestrates the two processes and writes the evidence. The serialization is harness-only, not the product wire format.
  This keeps every frozen surface unchanged and is ODR-safe because the conflicting types live in separate programs.
- An equally ODR-safe design is acceptable if you document it and prove no translation unit/binary contains both definitions.
- **If a frozen-surface rename is unavoidable:** stop and write a one-page errata proposal (e.g., E3 `Source` → `WireSource`, or E4 `Source` → `MeasureSource`), list every affected file and the gates that must re-run (`E3-G`, `E4-G`, `E5-G`, `E6-G`), and keep the gate `BLOCKED`. Do not implement the rename unilaterally.

---

## 8. PR, CI, and honesty

- The branch has no PR. Open a **draft** PR against `h2-gates` titled `E6-G: BLOCKED — 4 KiB KAT spec defect + completion` with the report, proof, preflight evidence, and spec correction. Do not mark it ready, do not claim PASS, do not self-merge.
- If the project does not use draft PRs, open a normal PR explicitly marked `BLOCKED` in the title/body and do not merge it.
- Keep the existing preflight `BLOCKED` run as evidence. After the correction and the full integrated gate, run the E6-G workflow; require every substantive check green. Update the PR title/body and mark ready only when the gate is green and the committed evidence matches the run.
- Report the new head SHA, the authoritative run ID/URL, and the final verdict. If F11/F12 are unavailable, the verdict is `BLOCKED`, not PASS.
- Do not touch E0–E5/H3 evidence or workflows except a minimal, justified, compatible fix kept green and documented. No E7 linkage. E6 component calls E3 `encoded_size` only. Strict `-Wall -Wextra -Werror`; no build artifacts committed.

---

## 9. Done when

1. The E6 spec §12.3 correction and the work-order update are committed and reviewed.
2. The corrected KAT exercises all eight classes; the 4 KiB attempts are retained as defect evidence, not relabeled.
3. C16, C18, and the integrated E6-G gate are implemented; all substantive rows PASS (or the gate is honestly BLOCKED, with the exact reason).
4. The E3/E4 `Source` collision is resolved ODR-safely without changing frozen surfaces, or an errata proposal is recorded and the gate remains BLOCKED.
5. The report states the verdict, the proof, the fixture identities, and the authoritative green run (or BLOCKED reason).
6. A PR against `h2-gates` exists — draft/blocked until the gate is green, ready when it is.
