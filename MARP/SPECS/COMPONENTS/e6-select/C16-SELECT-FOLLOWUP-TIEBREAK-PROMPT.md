# C16 SELECT — follow-up: resolve the §7.4 tie-break and finish the component

**Work item:** C16 `SELECT`, sub-component 2 of 4 of **E6 SELECT**. This follows the incomplete C16 attempt that added only `include/mapr/e6/e6_select.hpp` and stopped.
**Repository:** `nexuss0781/MARP`. **Base:** `h2-gates` at `0e1327e` (C17 merged green). **Branch:** continue your current C16 branch; if it is not based on `0e1327e`, rebase it.
**Status:** **C16 is incomplete.** A header is not a deliverable. There is no commit, push, PR, green C16 CI run, selector, tests, gate, or evidence. Finish the component.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Do not stop at a finding. If a normative ambiguity blocks a decision, adopt the narrow correction below, implement it, record it as an errata, and keep the gate honest. Do not leave uncommitted work.

---

## 1. Your two findings are accepted

### 1.1 `canonical_key` truncation

Confirmed: `engine/src/e2/e2_canon.cpp` caps descriptor keys at `kKeyCap = 1 MiB` and truncates child keys deterministically (`append_child_capped`). It is not an injective structural identity for large terms. **Do not use E2 `canonical_key` for C16 beam dedup or the §7.4 tie key.** Use an exact E6-local structural identity:

- Post-order over the canonical `Ir`.
- Atom identity = `(length, SHA-256)`; never the atom-table index.
- Node identity = kind, exact params, and the interned canonical ids of the arguments.
- Intern each exact key in a `std::map<std::string, u32>` (or equivalent) to assign a compact canonical id. Child ids are interned before the parent, so the key is O(nodes) in size, not exponential, and has no truncation.
- Use that canonical id for duplicate collapse, beam identity, and the "canonical child ids" field.
- For equality-only checks you may use E2 `structurally_equal`; for ordering use the exact interned id and the tuple below.

Record this choice in the report. Do not change frozen E2.

### 1.2 The parent §7.4 tuple is missing E2 node parameters

Confirmed by the prototype's genuine pair: two `Lfsr` terms with equal cost and identical `(kind, argc, children, a, b, morph, predictor_id)` but `lfsr_init = 1` vs `257`. E2 stores `lfsr_conn`, `lfsr_init`, `affine_start`, `affine_step`, `morph_k`, and `predictor_param` in separate `Node` fields, and parent §7.4 does not list them. The tie therefore falls to "lexicographic wire bytes", which E6 may not compute (E3 `encode` is forbidden). This is a **specification defect in the parent tuple**, not a reason to stop.

---

## 2. Approved narrow correction (implement it)

Extend the §7.4 tuple with the E2 denotation-affecting parameter slots, keeping the existing prefix order and appending the missing fields before the wire-byte component:

```text
(kind, argc, canonical child ids, a, b, morph, predictor_id,
 morph_k, lfsr_conn, lfsr_init, affine_start, affine_step,
 predictor_param, lexicographic wire bytes)
```

Rules:

- Compare in that order. `kind` by numeric value; `argc` exact; child ids by canonical order; `a`, `b` as exact integers; all other fields exact.
- Only the fields relevant to the kind participate; irrelevant fields are zero. `morph_k` belongs with `morph`; `lfsr_conn`/`lfsr_init` with `Lfsr`; `affine_start`/`affine_step` with `Affine`; `predictor_param` with `Predictor`.
- `canonical child ids` are the exact interned identities from §1.1. For an `Atom`, the identity is `(length, SHA-256)`.
- The final "lexicographic wire bytes" component remains in the tuple as a last resort, but with an exact structural identity it is **unreachable for distinct canonical terms**: two alternatives that agree on every preceding field have the same canonical id and are collapsed as duplicates. Document this and assert it in the tie-break test. Do not call E3 `encode` to obtain wire bytes.
- The LFSR pair must now resolve deterministically at `lfsr_init` (`1 < 257`), independent of input order. If it does not, the tuple is still incomplete; record the exact values and keep the case `BLOCKED`.
- If a genuinely distinct pair still ties through every field above, that is a remaining specification defect: write the one-page errata in the report, keep the row `BLOCKED`, and do not fabricate a winner from a hash, pointer, Dag index, input order, or E3 `encode`.

Apply the correction to:

1. `SPECS/COMPONENTS/e6-select/SPECS.md` §4.4 — replace "exactly parent §7.4" with the amended tuple and the exact-identity rule. Add a short **errata** note explaining the missing E2 fields. The E6 gate is the only consumer; this does not change E2/E3/E4/E5 surfaces.
2. `SPECS/SPECS-V2.md` §7.4 — add the same errata note and amended tuple, or, if the project requires a separate spec PR, open that small PR first and reference it in the C16 report. Do not let the spec process block the implementation: build against the amended tuple and record the PR.
3. `MARP/SPECS/COMPONENTS/e6-select/C16-SELECT-PROMPT.md` §7 — update the tuple text so the work order and the spec agree.

No other selection semantics change. Cost, alternatives, verification, beam width, and assembly stay exactly as specified.

---

## 3. Complete C16 — the actual deliverable

Implement the full component per `C16-SELECT-PROMPT.md`:

- `select(SelectionInput)` and `estimate_bits(const Ir&)`.
- Tree indexing: pre-order, leaves at `base(L) > 0`, single-leaf large tree, empty input, exact candidate alignment.
- Alternatives: candidate, atom (1 MiB split), concat of children's best, repeat when all children are structurally identical and the length is an exact multiple.
- Exact re-verification of every alternative: `check_well_formed`, `check_canonical`, length, `eval_stream` equals the source range; a failure is `Invalid` and aborts, never a lower-ranked option.
- Cost: `8·encoded_size(canon(T)) + Σ atom_bits + Σ model_bits`, parent §6.8 double count, memoised by the exact canonical id; the estimate is never a size.
- Ranking: `(cost_bits, amended tie_key)`, first `beam_width` distinct canonical ids; duplicates collapsed before ranking.
- Assembly: `canon(root)`, re-verify denotation, assign final `klass` via C17 `classify_atom`, `check_canonical`, return `Ir`.
- Errors: `Invalid`, `Limit`, `Io`, `Mismatch` per §9. No panic/throw past `Result`.

The C16 component requests E3 `encoded_size` only, through the existing size adapter/process worker. It must not include `e3_wire.hpp` or call `encode`, `decode`, or `validate`.

---

## 4. Tests and evidence

### 4.1 Tests

- Empty input, one byte, one atom.
- Multi-level tree, leaves at `base(L) > 0`, single-leaf large tree, same-interval nodes at different depths.
- Exact candidate alignment; partial/offset candidate not selectable.
- Candidate/atom/concat/repeat alternatives; duplicate canonical ids collapsed; beam width respected.
- Cost double count; `estimate_bits` exact; memoisation does not change the result.
- Non-canonical or wrong-length alternative rejected; corrupted candidate aborts with `Invalid` and no root.
- **LFSR tie:** `init 1` vs `257`, equal cost, both input orders, permuted child order where applicable; winner resolves at `lfsr_init`, never wire bytes.
- **Exact identity:** construct two large terms whose E2 `canonical_key` would truncate to the same 1 MiB prefix but whose full structure differs; prove C16 keeps them distinct. This is the regression test for §1.1.
- Assembly classification does not change denotation, ids, lengths, payloads, or order.

### 4.2 Evidence

```text
specs_and_reports/v2/gates/C16-SELECT.tsv
specs_and_reports/v2/logs/C16-SELECT.log
specs_and_reports/v2/logs/C16-SELECT-tiebreak.log
specs_and_reports/v2/corpus/E6/select.tsv
specs_and_reports/v2/evidence/C16/SHA256SUMS
REPORT/E6/C16-SELECT-REPORT.md
```

`C16-SELECT.tsv` columns:

```text
case  input_bytes  tree_nodes  candidates  beam_width  selected_kind  selected_length  estimate_bits  verdict  log
```

`C16-SELECT-tiebreak.log` records both terms' full amended tuple, cost, winner, both input orders, and the truncation-collision case. The report includes the errata text, the exact tuple, the LFSR values, and the exact-identity design.

---

## 5. CI and PR — mandatory

- `engine/Makefile.c16`, `.github/workflows/e6-c16.yml` named `MARP E6 C16 SELECT CI`.
- Isolation: `nm -u` on the C16 component shows no E3 wire symbol; the only size request is `e6_detail::size_only`; the worker may call E3 `encoded_size` only. No E7, plugin, C18 `run`, or integrated harness.
- No floating point, clock, locale, environment, randomness, or file-name/media-type branching.
- Strict build, unit tests, gate, `--verify`, repeat-diff, ASan/UBSan, earlier manifests (C17 and E0–E5/H3).
- If any row is genuinely `BLOCKED`, the workflow exits non-zero at the verdict step; no PASS claim.
- Commit and push. Open a PR against `h2-gates`:

```bash
gh auth switch --user nexuss0781
git push -u origin HEAD
gh pr create --repo nexuss0781/MARP --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "C16 SELECT: exact beam selection and §7.4 tie-break" \
  --body-file REPORT/E6/C16-SELECT-REPORT.md
```

- Do not self-merge. Report the head SHA, green CI run ID/URL, evidence regenerated, and any `BLOCKED` row.

---

## 6. Done when

1. The amended tuple and exact structural identity are implemented and documented.
2. The LFSR pair resolves deterministically at `lfsr_init` in both input orders.
3. The truncation-collision regression test passes.
4. The full selector, tests, gate, evidence, manifest, report, Makefile, and workflow are committed.
5. C16 CI is green on the pushed head; the PR against `h2-gates` is open.
6. The report states **C16 complete** (or an honest `BLOCKED` with the exact remaining defect). A header-only branch is not completion.
