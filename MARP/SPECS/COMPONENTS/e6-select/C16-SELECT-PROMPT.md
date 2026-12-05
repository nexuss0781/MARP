# C16 — SELECT — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C16 `SELECT` — sub-component 2 of 4 of **E6 SELECT** (MARP2-E6). This is the component that resolves the remaining §7.4 tie-break blocker.
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.
**Base:** the latest **`h2-gates`** head **after the C17 CLASSIFY PR is merged green**. Do not branch from `master` and do not start from PR #32's branch.
**Depends on:** C17 (`classify_atom`, frozen by its merged PR), E1, E2 (canon/term/eval/DAG), E3 (`encoded_size` only, behind the size adapter), E4 (`Source`, `Segment`, `Provenance`, `Policy`), E5 (`CandidateSet`, `Candidate`, verified candidates). **C16 MUST NOT link E7, plugins, the C18 pipeline, or the integrated E6-G harness.**
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses. Strict `-O2 -Wall -Wextra -Werror`.
**Required outcome:** C16 is complete only when its acceptance checklist is satisfied by a **green GitHub Actions CI run** with implementation, tests, harness-generated evidence/log/manifest, and report committed and pushed, **and a pull request against `h2-gates` is open**. Do not self-merge. C16 does **not** claim E6-G.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with `SPECS/COMPONENTS/e6-select/SPECS.md` §4.1–§4.6, §5.1–§5.2, and parent §7.4, implement it, and record the decision in the report.

> **Tie-break amendment:** read `C16-SELECT-FOLLOWUP-TIEBREAK-PROMPT.md` before §7. The §7.4 tuple is extended with the E2 denotation-affecting parameter slots; E2 `canonical_key` is not used for exact identity because it truncates at 1 MiB.

> **Authority:** selection is the only authority that admits a term into the root. It chooses among verified terms; it never verifies by choosing. A candidate that fails re-verification is `Invalid`, never a lower-ranked alternative.

---

## 1. Mission

Implement C16 SELECT:

1. `select(SelectionInput)` — bottom-up beam selection over the E4 segment tree.
2. `estimate_bits(const Ir&)` — the exact integer §4.3 estimate.
3. The full parent §7.4 tie-break, including the final lexicographic component.
4. Assembly and final classification of the selected `Ir`.

C16 is testable on bounded synthetic trees and candidate sets. It does not implement `run`, threading, spill, plugins, the wire, or the integrated fixtures.

---

## 2. Public surface

Keep the normative §8 signature:

```cpp
namespace marp::v2 {

struct SelectionInput {
    const CandidateSet& candidates;
    const std::vector<Segment>& tree;
    const Provenance& provenance;
    const Policy& policy;
};

Result<Ir>  select(const SelectionInput&);
BigInt      estimate_bits(const Ir&);

}  // namespace marp::v2
```

The prototype added `const Source* source = nullptr` to `SelectionInput` because the frozen E4 `Provenance` carries a digest, not the source, and exact re-verification needs the bytes. That additive field is acceptable and is the narrow reading; keep it, document it, and fail closed (`Io`/`Invalid`) when it is absent. Do not change the frozen E4 `Provenance`.

Keep the checked entry points (`select_checked`, `estimate_bits_checked`) if they preserve E4 `Io`/`Mismatch`; otherwise adapt at the gate boundary and document it. Do not make the normative entry points throw.

---

## 3. Tree indexing

- The E4 tree is pre-order from the coarsest active scale. Each `Segment` has `begin`, `end`, `depth`, and absolute `level`.
- Leaves may be at `base(L) > 0` (65 MiB → 6, 1 GiB → 7, 4 GiB → 8). **Never assume leaves are level 0.**
- Derive children from the pre-order intervals and depths (or an equivalent exact index). Consecutive nodes may share the same interval across levels; distinguish them by `depth`, not by interval alone.
- A single-leaf tree at level `> 0` is valid.
- `L = 0` is one zero-length leaf `[0,0)` and selects the `Empty` term, not an empty atom.
- The tree must be internally consistent: sorted, contiguous, children partition the parent. Inconsistency is `Invalid`.

---

## 4. Selectable candidates and alternatives

A candidate is selectable at a node iff `candidate.where` equals that node's interval **exactly**. Candidates that do not align are not selectable. E5 emits verified candidates; E6 re-verifies every alternative it admits.

For each node, bottom-up, build up to `beam_width` alternatives:

1. **Candidate:** `canon(c.fragment)` for every selectable verified candidate. Exact alignment only.
2. **Atom:** `Atom(residual)` for the node's bytes. If the node is larger than `kAtomMax` (1 MiB), canonicalise as a `Concat` of 1 MiB atoms. This alternative is always available subject to the atom budget.
3. **Concat:** `canon(Concat(best_1, …, best_k))` over the node's children, where each `best_i` ranges over that child's beam.
4. **Repeat:** if all children alternatives are structurally identical and the node length is an exact multiple, `canon(Repeat(child, k, 0))`.

Collapse duplicate `canonical_key`s before ranking. The Atom alternative guarantees at least one alternative whenever the atom budget suffices.

`beam_width`, atom budget, and candidate caps come from the frozen policy/effort mapping (§5.6). Do not invent a second policy. Record the effort-5 values in the report.

---

## 5. Exact re-verification

Every alternative must pass, against the node's source range:

```text
check_well_formed(t)
∧ check_canonical(t)
∧ ℓ(t) = node length
∧ eval_stream(t) = source[node]
```

Use E2 `check_well_formed` / `check_canonical` and `PreparedEval::eval_stream` (or `eval_range`) with a comparing sink. Stream the range; never materialise a multi-GiB node.

A failure returns `Invalid` and aborts selection. It is **never** silently dropped, ranked lower, or replaced by the Atom alternative. A candidate whose declared range or denotation differs is an error, not a fallback.

The corrupted-candidate test must construct a candidate whose denotation differs from its declared range, call `select`, and require `Invalid` with no root.

---

## 6. Cost and ranking

Implement §4.3 exactly:

```text
cost_bits(T) = 8 * encoded_size(canon(T))
             + Σ atom_bits(atom)
             + Σ model_bits(class(atom))
```

- `encoded_size` is E3's exact canonical wire size and the **only** E3 operation C16 may request. Because the frozen E3 and E4 headers both define `marp::v2::Source` with incompatible signatures, keep the prototype's ODR-safe process boundary: the C16 component calls `e6_detail::size_only(const Ir&)`, and a separate gate worker executable calls E3 `encoded_size` and returns the exact `BigInt`. The component must not include `e3_wire.hpp` and must not call `encode`, `decode`, or `validate`.
- `atom_bits` follows parent Appendix A using a provisional class. `classify_atom` is the recommended provisional class (one source of truth); memoise by atom digest.
- `model_bits` is the fixed §4.3 table: `OPAQUE 128`, `SPARSE 64`, `LOW_ENTROPY 64`, `PERIODIC_RESIDUAL 64`, `TEXTUAL 128`, `NUMERIC_PLANE 64`, `CODE_LIKE 64`, `TOKEN_STREAM 64`.
- The estimate counts atom payloads twice (E3 wire size includes them; Appendix A adds `atom_bits` again). Implement the double count, record it in the report, and never call the estimate a size.
- `cost_bits` is an integer number of bits, memoised by `canonical_key`. The key must be a true structural identity (kind, args, params, atom lengths and SHA-256), not a Dag index, pointer, or insertion order.

Rank by `(cost_bits, tie_key)` and keep the first `beam_width` distinct canonical keys.

---

## 7. The §7.4 tie-break — the blocker

`tie_key` implements the amended parent §7.4 tuple:

```text
(kind, argc, canonical child ids, a, b, morph, predictor_id,
 morph_k, lfsr_conn, lfsr_init, affine_start, affine_step,
 predictor_param, lexicographic wire bytes)
```

Compare in that order: `kind` by numeric value; `argc` exact; canonical child ids as exact interned structural identities (not Dag indices); `a`, `b` exact; then `morph`, `predictor_id`, `morph_k`, `lfsr_conn`, `lfsr_init`, `affine_start`, `affine_step`, and `predictor_param`. Only the fields relevant to a kind participate; irrelevant fields are zero. An Atom's content-addressed identity is `(length, SHA-256)`, never the atom-table index.

The original parent tuple omitted `morph_k`, LFSR connection/init, affine start/step, and predictor parameter. This amendment appends those E2 denotation-affecting slots before the wire-byte component. The final wire-byte component is unreachable for distinct terms under exact structural identity: agreement on all preceding fields means the terms are identical and collapsed as duplicates. Do not call E3 `encode` to obtain wire bytes.

The prototype returns `Limit` at the beam boundary when a tied pair reaches the final comparison. That is not a §7.4 resolution. The prototype's tie-break log demonstrates an equal-cost LFSR pair (`init 256` vs `init 257`) whose winner was computed harness-side. **Resolve this in C16:**

1. Complete the seven structural fields. If the LFSR pair differs in `a`/`b` or another node parameter, it must resolve there. Record the exact tuple for both terms.
2. For every distinct equal-cost pair in the test corpus, show that at least one of the seven fields differs. If all seven fields are equal, the two alternatives are the same canonical term and must be collapsed as duplicates — not ranked.
3. Only if a genuinely distinct pair remains tied through all seven fields: **stop, keep the case `BLOCKED`, and write a one-page errata proposal** in `REPORT/E6/C16-SELECT-REPORT.md`. The proposal must choose one of:
   - **(A)** amend parent §7.4's final component to a named, exact E2 canonical structural byte order (define the bytes and prove the order is total and deterministic); or
   - **(B)** add an E3 size-only comparator behind the existing process boundary as a frozen-surface change. List every affected file and the gates that must re-run (`E3-G`, `E4-G`, `E5-G`, `E6-G`), and do not implement it without approval.
   Not permitted: calling E3 `encode`, hashing a term as a substitute, input order, Dag id, pointer value, wall clock, or silently dropping a tied alternative.
4. The tie-break test constructs equal-cost alternatives in **both input orders** (and permuted child order where semantics allow) and requires the same §7.4 winner. The winner must be independent of insertion order.

The C16 gate is not PASS while this case is `BLOCKED`.

---

## 8. Assembly

After the root alternative is chosen:

1. `canon(root)`.
2. Re-verify denotation against the source.
3. Assign final `klass` to every atom via C17's `classify_atom`.
4. Re-run `check_canonical`; classification must not alter ids, lengths, payloads, or order.
5. Return the `Ir`.

Atom sharing follows E2's `Dag` rules. The selector's cost does not model sharing exactly; the final wire size is measured by E6-G.

---

## 9. Errors

| condition | code |
|---|---|
| candidate fails re-verification | `Invalid` (abort) |
| candidate length does not match its node | `Invalid` |
| tree and candidate ranges disagree | `Invalid` |
| atom budget exhausted and no alternative | `Limit` |
| beam budget exhausted | not an error; the best current alternative stands |
| spill/I/O failure | `Io` |
| source unreadable during verification | `Io` |
| output term length mismatch | `Mismatch` |

No operation panics, throws past `Result`, or terminates the process.

---

## 10. Tests and evidence

### 10.1 Tests

- Empty input (`Empty`, not an empty atom), one byte, one atom.
- Multi-level tree, leaves at `base(L) > 0`, single-leaf large tree, consecutive same-interval nodes at different depths.
- Candidate alignment: exact match accepted; partial/offset candidate not selectable.
- Alternatives: candidate vs atom vs concat vs repeat; duplicate canonical keys collapsed.
- Cost: double count; `estimate_bits` exact; memoisation does not change the result.
- Re-verification: non-canonical alternative rejected; wrong-length alternative rejected; corrupted candidate aborts with `Invalid` and no root.
- Beam: width respected; best alternative stands when the beam is full.
- **Tie-break:** equal-cost pair in both input orders; full tuple; permuted child order; the LFSR pair; any genuine seven-field tie produces the errata proposal and `BLOCKED`, not a fabricated winner.
- Assembly: final classification does not change denotation, ids, lengths, payloads, or order.

### 10.2 Evidence

Write from the gate process, never by hand:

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

`corpus/E6/select.tsv` records each synthetic case: id, source SHA-256, exact tree `(begin,end,depth,level)` list, exact candidate `(where,fragment hash)` list, and the intended alternative. `C16-SELECT-tiebreak.log` records both terms' full tuple, cost, winner, and both input orders.

`SHA256SUMS` hashes every evidence/log/corpus/report file the gate writes and every C16 source file that determines the result. The gate supports `--verify` and `--out-root`; CI regenerates to a temporary root and byte-diffs.

---

## 11. Build and CI

- Add `engine/Makefile.c16` (isolated). It builds the C16 library, `bin/c16_test`, and `bin/c16_gate` plus the size worker. It links only E1/E2/E4/E5 + C17 + C16; the size worker links E1/E2/E3 and the harness transport. No E7, no plugin loader, no C18 `run`.
- Add `.github/workflows/e6-c16.yml`, named `MARP E6 C16 SELECT CI`. Run on push to `h2-gates`/`arena/**`, pull requests, and `workflow_dispatch`.
- The workflow must:
  1. **Isolation:** source checks reject E7, plugin loader, C18 `run`/pipeline, integrated harness, and E3 `encode`/`decode`/`validate` in the C16 component. `nm -u` on `e6_select.o` (and the C16 library) must show no E3 wire symbol; the only size request is `e6_detail::size_only`. The size worker may reference E3 `encoded_size` only.
  2. **No environment:** no clock, locale, filesystem, fstream, random, `getenv`, `getpid`, file name/extension/media-type branching in the C16 component.
  3. **No floating point** in C16.
  4. **Build** with `-O2 -Wall -Wextra -Werror`; no warnings.
  5. **Unit tests:** `bin/c16_test` covers §10.1.
  6. **Gate:** `bin/c16_gate --out-root "$RUNNER_TEMP/c16"`; require exit 0 and every row `PASS` (or an honest `BLOCKED` row for the tie-break errata, in which case the workflow exits non-zero at the verdict step).
  7. **Verify and repeat-diff** every artifact.
  8. **Sanitizers:** ASan+UBSan on the unit/gate suite; no findings.
  9. **Earlier manifests:** verify C17 and the inherited E0–E5/H3 manifests; do not alter them.
- Timeout: 15 minutes. No build artifacts committed.

---

## 12. Deliverables

```text
include/mapr/e6/e6_select.hpp
engine/src/e6/e6_select.cpp
engine/src/e6/size_boundary.hpp
engine/src/e6g/c16_gate.cpp
engine/src/e6g/c16_cases.hpp
engine/src/e6g/c16_cases.cpp
engine/src/e6g/process_transport.hpp
engine/src/e6g/process_transport.cpp
engine/src/e6g/ir_transport.hpp
engine/src/e6g/ir_transport.cpp
engine/src/e6g/wire_worker.cpp
engine/tests/e6/selector_test.cpp
engine/Makefile.c16
.github/workflows/e6-c16.yml
specs_and_reports/v2/gates/C16-SELECT.tsv
specs_and_reports/v2/logs/C16-SELECT.log
specs_and_reports/v2/logs/C16-SELECT-tiebreak.log
specs_and_reports/v2/corpus/E6/select.tsv
specs_and_reports/v2/evidence/C16/SHA256SUMS
REPORT/E6/C16-SELECT-REPORT.md
```

Reuse the prototype's transport only if it is ODR-safe and documented. No C18 pipeline, no plugin implementation, no integrated fixture evidence.

---

## 13. Report (`REPORT/E6/C16-SELECT-REPORT.md`)

Include:

1. Environment, base branch, head SHA, authoritative CI run ID and URL.
2. Files added/changed; what was reused from PR #32 and what was replaced.
3. Tree indexing, alternatives, re-verification, cost, double count, memoisation, beam, assembly.
4. **Tie-break:** the full tuple, the LFSR pair's exact values, how it resolved, both input orders, and any `BLOCKED` case. If an errata is proposed, include the one-page proposal and the affected gates.
5. Corrupted-candidate and all error-code results.
6. Isolation confirmations: `nm -u`, no E3 encode/decode/validate, no E7, no plugin, no C18.
7. Limitations and handoff: C18 owns `run`/threads/spill; E6-G owns the wire and large fixtures. C16 does not claim E6-G.
8. Evidence manifest summary and the exact verdict: **C16 complete** or **C16 BLOCKED/FAIL** with reasons.

---

## 14. Acceptance checklist (green in CI)

- [ ] `select` and `estimate_bits` implement §4.1–§4.6 and §5.1–§5.2.
- [ ] Leaves at `base(L) > 0`, single-leaf large tree, empty input, and exact candidate alignment handled.
- [ ] Candidate/atom/concat/repeat alternatives; duplicate keys collapsed; beam width respected.
- [ ] Every alternative re-verified exactly; corrupted candidate aborts with `Invalid` and no root.
- [ ] Cost is §4.3 with the parent §6.8 double count; estimate is never called a size.
- [ ] Full §7.4 tuple implemented; tie-break is independent of input/child/insertion order.
- [ ] Any genuine seven-field tie yields a documented errata proposal and `BLOCKED`, never a fabricated winner.
- [ ] Final classification does not change denotation, ids, lengths, payloads, or order.
- [ ] C16 component requests E3 `encoded_size` only; no `encode`/`decode`/`validate`; no E7; no plugin; no C18.
- [ ] No floating point, environment, clock, locale, randomness, or file-name/media-type branching.
- [ ] Build warning-free; tests pass; ASan/UBSan clean.
- [ ] Evidence gate-written, `--verify`-able, repeat-diff clean; earlier manifests green.
- [ ] Report committed with the exact CI run and a clear **C16 complete** verdict.
- [ ] Pull request against `h2-gates`; not self-merged.

---

## 15. Open the pull request

```bash
gh auth switch --user nexuss0781
git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "C16 SELECT: exact beam selection, §7.4 tie-break, evidence" \
  --body-file REPORT/E6/C16-SELECT-REPORT.md
```

- Base is `h2-gates`, never `master`.
- The PR body links the authoritative green CI run and states that the committed evidence matches it.
- If a PR for this branch exists, push and edit it; do not duplicate.
- **Do not self-merge.** Record the PR URL in the report and the final message.

**C16 is complete only when the checklist is satisfied by green CI with committed evidence and the PR is open. C18 PLAN starts from the merged C16 head.**
