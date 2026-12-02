# C13 — TRANSFORM — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C13 `TRANSFORM` (exact byte-level transformations and witnesses), sub-component 2 of 4 of **E5 STRUCTURE** (MARP v2).  
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.  
**Base:** Start from the latest **`h2-gates`** head (E1/E2/E4-G frozen; C12 landed/green or available per integration state; E3-G closed; H3 oracle and H4 fuzz green). Do **not** reimplement H1–H4 or E1–E4/C12 semantics except minimal, justified integration fixes kept green in CI.  
**Depends on (frozen/required):** **E1, E2, E4** surfaces; C12's shared verifier/budget ledger. **E5 MUST NOT link E3, E6, E7.** Gate ordering requires **E4-G** PASS.  
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses.  
**Required outcome:** C13 is complete only when its **acceptance checklist is satisfied by a green GitHub Actions CI run** with implementation, tests, harness-written evidence/log/manifest, and report committed and pushed, **and a pull request is opened against `h2-gates` (§9)**. **E5-G is not claimed complete** by this prompt alone.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **Ordering:** C12 → **C13** → C14 → C15 → E5-G. Transforms use the shared verifier; no sub-component may select.

---

## 1. Mission
Implement **C13 TRANSFORM**: find exact byte-level transformations that expose structure, accepting a transform **only** when `B = g(A)` holds byte-exactly over the whole range.

1. **Transform families (§5.2, §4.6):**
   - family 0 — transpose/stride reshape: interpret a range as `k × m`; rows are contiguous `Slice`s; `Interleave(children, 1)` yields the column-major transpose. Only when the range is exactly `k × m`; otherwise skip, never pad.
   - family 1 — endianness swap `Morph(SWAP16/32/64)` and bit reversal `Morph(BIT_REVERSE8/REVERSE_BITS)`.
   - family 2 — inversion `Morph(INVERT8)` and rotation `Morph(ROTL8/ROTR8, k)`.
   - family 3 — whole-segment reversal `Morph(REVERSE_BYTES)`.
   - family 4 — XOR against a reference range `A` aligned with `B`: `Xor(A, Atom(B ⊕ A))`.
   - family 5 — delta/predictor residual: `Predictor(DELTA8,0,Atom(residual))` or `STRIDE_*`.
   - family 6 — alignment/long exact match at any offset via the index; shared node/slice.
2. **Exactness (§5.2, E5-I7):** an approximate match is not a transform. Report a transform only when the whole range matches exactly.
3. **Witness (§4.1):** record `a_begin`, `b_begin`, `len`, `morph`, `param`, and `sha256` of the witness inputs. Zero unused fields.
4. **Verification (§4.2, §5.5):** every candidate passes `check_well_formed`, `check_canonical`, `ℓ = len`, and `eval_stream(fragment) = source[where]` before it enters the result.
5. **Budget (§4.3, §5.6):** `transform_trials` (default `1<<20`); trials ordered by family, then range begin, then parameter; exhaustion stops the source and returns only verified candidates.

C13 proposes candidates. It must **not** choose a root term, compare by cost, classify atoms, write wire, or translate to MAU.

---

## 2. Normative requirements (MARP2-E5 §4.1–§4.6, §5.2, §5.5–§5.6, §6, §8, §9)
- **Surface (align with project; exposed for gate isolation):**
  ```cpp
  Result<std::vector<Candidate>> find_transforms(Source&, const Segment&, const Policy&);
  ```
- **Candidate (§4.1):** `Segment where; Ir fragment; Origin origin; u8 family; Witness witness; bool verified; u64 est_bits;`.
- **Families (§4.6):** `Transform` 0 transpose/stride, 1 endianness/bit reversal, 2 inversion/rotation, 3 whole-segment reversal, 4 XOR against reference, 5 delta/predictor residual, 6 alignment/long exact match.
- **Ordering (§4.4):** return sorted by `(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)`.
- **Invariants (§6):** E5-I1–E5-I12, especially I1 verification, I3 range containment, I4 total order, I5 determinism, I7 exact-only transforms, I9 no partial candidate, I11 no `klass`/wire, I12 no hash-only acceptance.
- **Errors (§9):** `Io`; `Invalid` malformed segment; failed candidates dropped and counted; `Limit` after candidate cap with all found candidates verified.
- **No FP/locale/clock/random/global mutable state.**

---

## 3. Execution model (local test + CI validation)
- **Local-first:** build/test locally, including 1-vs-4 thread determinism.
- **CI-authoritative:** green GitHub Actions run with committed harness-generated evidence/log/manifest/report.
- **Isolation:** e.g. `engine/Makefile.c13` or e5 targets, `.github/workflows/e5-c13.yml`, `specs_and_reports/v2/gates/C13-TRANSFORM.tsv`, `specs_and_reports/v2/logs/C13-TRANSFORM.log`, `specs_and_reports/v2/evidence/C13/`, `REPORT/E5/C13-TRANSFORM-REPORT.md`. No regressions.

---

## 4. Deliverables (follow repo conventions)
```text
include/mapr/e5/... or engine/include/...      (C13 surface as needed)
engine/src/e5/...                             (transform search/witness implementation)
engine/tests/e5/...                           (tests)
engine/Makefile.c13 (or isolated e5 targets)
.github/workflows/e5-c13.yml
specs_and_reports/v2/gates/C13-TRANSFORM.tsv
specs_and_reports/v2/logs/C13-TRANSFORM.log
specs_and_reports/v2/evidence/C13/SHA256SUMS
REPORT/E5/C13-TRANSFORM-REPORT.md
```
Strict flags, no build artifacts committed.

---

## 5. Test strategy and evidence (C13-focused)
- **Correctness:** constructed fixtures for each family (transpose/stride, endianness, bit reversal, inversion, rotation, reversal, XOR, delta/predictor, alignment) with exact expected witnesses.
- **Exactness trap:** near-miss transforms (one byte off) must yield **no** candidate, not an approximate one.
- **Witness fields:** `a_begin`/`b_begin`/`len`/`morph`/`param`/`sha256` match the constructed ground truth; unused fields zero.
- **Determinism:** two runs and 1-vs-4 threads produce byte-identical sorted candidate sets.
- **Budget:** forced tiny `transform_trials` terminates and returns only verified candidates; overflow recorded.
- **Evidence:** harness-written TSV/log/manifest committed.

---

## 6. Relationship to E5-G (do not overclaim)
- **C13 complete:** transform search/witness implementation and C13 evidence green in CI.
- **Not complete:** C14 GENERATE, C15 INDEX, integrated **E5-G** (full `S-*` corpus, zero false candidates, 99.9 % coverage, all families, 1-vs-4 identical) — follow in later prompts.

---

## 7. Report (`REPORT/E5/C13-TRANSFORM-REPORT.md`)
Include: (1) Environment/base/branch/CI run ID+URL, (2) Files changed/added (no E3/E6/E7 linkage), (3) Transform families, witness schema, exactness and budget behaviour, (4) Test/evidence results and determinism, (5) Spec readings/decisions, (6) Limitations and handoff to C14/E5-G.

---

## 8. Acceptance checklist (green in CI)
- [ ] Builds warning-free; tests pass; no regressions.
- [ ] All seven transform families implemented per §5.2 with exact whole-range checks; near-misses rejected.
- [ ] Witness fields exact; candidates pass well-formedness, canonicality, length equality, and byte-exact expansion.
- [ ] Candidate set sorted per §4.4 and identical across runs and 1-vs-4 threads.
- [ ] Budget exhaustion terminates and emits no unverified candidate.
- [ ] No E3/E6/E7 linkage; no term selection, no `klass`, no wire emission.
- [ ] Evidence/log/manifest/report committed and matching final green CI run.
- [ ] `REPORT/E5/C13-TRANSFORM-REPORT.md` committed.
- [ ] Pull request opened against `h2-gates`; URL recorded in the report.

---

## 9. Open the pull request (mandatory — the work is not done without it)

Finishing the code and evidence is **not** completion. After the final green CI run, with every evidence/log/manifest/report file committed and pushed to your working branch, you **MUST** open a pull request against **`h2-gates`**.

```bash
# Authenticate as the project account if needed.
gh auth switch --user nexuss0781

# Push the branch that contains the green run.
git push -u origin HEAD

# Open the PR. Base MUST be h2-gates, never master.
gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "E5 C13 TRANSFORM: exact transform search and witnesses" \
  --body-file REPORT/E5/C13-TRANSFORM-REPORT.md
```

Rules:

- The **base branch is `h2-gates`**. Do not target `master`.
- The PR body must link the **authoritative green CI run ID and URL** and state that the committed evidence/log/manifest/report match that run.
- If a PR for this branch already exists, update it (push + edit the body) instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review; merging is a separate decision.
- Record the PR URL in `REPORT/E5/C13-TRANSFORM-REPORT.md` and in your final message. If no PR exists, the task is incomplete.

**Work until the checklist is satisfied by a green CI run with committed evidence/report, and the pull request against `h2-gates` is open — or a genuine blocker is proven and documented.**
