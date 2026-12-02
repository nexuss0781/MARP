# C14 — GENERATE — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C14 `GENERATE` (closed-catalogue generator synthesis), sub-component 3 of 4 of **E5 STRUCTURE** (MARP v2).  
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.  
**Base:** Start from the latest **`h2-gates`** head (E1/E2/E4-G frozen; C12/C13 landed/green or available per integration state; E3-G closed; H3 oracle and H4 fuzz green). Do **not** reimplement H1–H4 or E1–E4/C12/C13 semantics except minimal, justified integration fixes kept green in CI.  
**Depends on (frozen/required):** **E1, E2, E4** surfaces (E4 period/affine/entropy observations; E2 term algebra and jump-ahead), C12's shared verifier/budget ledger. **E5 MUST NOT link E3, E6, E7.** Gate ordering requires **E4-G** PASS.  
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses.  
**Required outcome:** C14 is complete only when its **acceptance checklist is satisfied by a green GitHub Actions CI run** with implementation, tests, harness-written evidence/log/manifest, and report committed and pushed, **and a pull request is opened against `h2-gates` (§9)**. **E5-G is not claimed complete** by this prompt alone.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **Ordering:** C12 → C13 → **C14** → C15 → E5-G. Generators are expanded and verified before acceptance; no sub-component may select.

---

## 1. Mission
Implement **C14 GENERATE**: synthesise candidates from the **closed catalogue only**, expanding and comparing every candidate byte-for-byte before acceptance.

1. **Catalogue (§5.3, E5-I6):**
   - family 0 — `Zero`: all bytes zero → `Zero(n)`.
   - family 1 — periodic tile: minimal period `p` from E4, fully verified, `p < n` → `Repeat(Atom(tile), q, r)` or `Repeat(child, q, r)` when the tile is itself structured.
   - family 2 — `Lfsr`: for ranges `<= 64 KiB`, take the bit sequence MSB-first; Berlekamp–Massey; if linear complexity `<= 64`, derive `(conn, init)` from the recurrence and initial state → `Lfsr(conn, init, n)` after exact expansion. For a segment at offset `s` of a longer stream, derive the state at `s` with E2 jump-ahead and emit `Lfsr(conn, state_s, n)` — the candidate is local. Above the bound, try only a pinned catalogue of `(conn, init)` pairs; every candidate still exact-verified. No statistical fit is accepted.
   - family 3 — `Affine`: exact affine check from E4 → `Affine(start, step, n)`.
   - family 4 — `Predictor`: for pid 0–4 and valid `param`, compute the residual and check exact reconstruction → `Predictor(pid, param, Atom(residual))`.
   - family 5 — grammar stream: desugared C12 candidate → `Concat`/`Repeat`.
2. **Verification (§4.2, §5.5):** every candidate passes `check_well_formed`, `check_canonical`, `ℓ = where length`, and `eval_stream(fragment) = source[where]` before it enters the result.
3. **Budget (§4.3, §5.6):** `generator_trials` (default `1<<18`); exhaustion stops the source and returns only verified candidates.

C14 proposes candidates. It must **not** choose a root term, compare by cost, classify atoms, write wire, or translate to MAU.

---

## 2. Normative requirements (MARP2-E5 §4.1–§4.6, §5.3, §5.5–§5.6, §6, §8, §9)
- **Surface (align with project; exposed for gate isolation):**
  ```cpp
  Result<std::vector<Candidate>> generate(Source&, const Segment&, const Policy&);
  ```
- **Candidate (§4.1):** `Segment where; Ir fragment; Origin origin; u8 family; Witness witness; bool verified; u64 est_bits;`.
- **Families (§4.6):** `Generator` 0 `Zero`, 1 periodic tile, 2 `Lfsr`, 3 `Affine`, 4 `Predictor`, 5 grammar stream.
- **Ordering (§4.4):** return sorted by `(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)`.
- **Invariants (§6):** E5-I1–E5-I12, especially I1 verification, I6 closed catalogue, I9 no partial candidate, I11 no `klass`/wire, I12 no hash-only acceptance.
- **Errors (§9):** `Io`; `Invalid` malformed segment; failed candidates dropped and counted; `Limit` after candidate cap with all found candidates verified.
- **No FP/locale/clock/random/global mutable state.**

---

## 3. Execution model (local test + CI validation)
- **Local-first:** build/test locally, including 1-vs-4 thread determinism.
- **CI-authoritative:** green GitHub Actions run with committed harness-generated evidence/log/manifest/report.
- **Isolation:** e.g. `engine/Makefile.c14` or e5 targets, `.github/workflows/e5-c14.yml`, `specs_and_reports/v2/gates/C14-GENERATE.tsv`, `specs_and_reports/v2/logs/C14-GENERATE.log`, `specs_and_reports/v2/evidence/C14/`, `REPORT/E5/C14-GENERATE-REPORT.md`. No regressions.

---

## 4. Deliverables (follow repo conventions)
```text
include/mapr/e5/... or engine/include/...      (C14 surface as needed)
engine/src/e5/...                             (generator synthesis implementation)
engine/tests/e5/...                           (tests)
engine/Makefile.c14 (or isolated e5 targets)
.github/workflows/e5-c14.yml
specs_and_reports/v2/gates/C14-GENERATE.tsv
specs_and_reports/v2/logs/C14-GENERATE.log
specs_and_reports/v2/evidence/C14/SHA256SUMS
REPORT/E5/C14-GENERATE-REPORT.md
```
Strict flags, no build artifacts committed.

---

## 5. Test strategy and evidence (C14-focused)
- **Correctness:** constructed fixtures for `Zero`, periodic tile (including `p < n` and `p = n`), `Lfsr` (pinned stream), `Affine` (step 0/1/3/255), `Predictor` (pid 0–4), grammar stream; each must expand byte-exactly.
- **LFSR bounds:** exact synthesis at `<= 64 KiB`; pinned-catalogue fallback above the bound; a mutated LFSR prefix must yield no false candidate.
- **Trap cases:** periodic with one mismatch, affine with one bad byte, LFSR with mutation — no candidate accepted.
- **Witness/fields:** generator parameters (`conn`, `init`, `start`, `step`, `pid`, `param`) match ground truth; unused fields zero.
- **Determinism:** two runs and 1-vs-4 threads produce byte-identical sorted candidate sets.
- **Budget:** forced tiny `generator_trials` terminates and returns only verified candidates; overflow recorded.
- **Evidence:** harness-written TSV/log/manifest committed.

---

## 6. Relationship to E5-G (do not overclaim)
- **C14 complete:** generator synthesis and C14 evidence green in CI.
- **Not complete:** C15 INDEX, integrated **E5-G** (full `S-*` corpus, zero false candidates, 99.9 % coverage, all families, 1-vs-4 identical) — follow in later prompts.

---

## 7. Report (`REPORT/E5/C14-GENERATE-REPORT.md`)
Include: (1) Environment/base/branch/CI run ID+URL, (2) Files changed/added (no E3/E6/E7 linkage), (3) Catalogue implementation, LFSR bound/jump-ahead, witness schema, budget behaviour, (4) Test/evidence results and determinism, (5) Spec readings/decisions, (6) Limitations and handoff to C15/E5-G.

---

## 8. Acceptance checklist (green in CI)
- [ ] Builds warning-free; tests pass; no regressions.
- [ ] Closed catalogue implemented exactly (Zero, periodic tile, Lfsr <= 64 KiB + pinned fallback, Affine, Predictor 0–4, grammar stream); no invented generator.
- [ ] Every returned candidate expands byte-exactly; mutated/trap inputs yield no false candidate.
- [ ] LFSR jump-ahead produces local, exact candidates at non-zero offsets.
- [ ] Candidate set sorted per §4.4 and identical across runs and 1-vs-4 threads.
- [ ] Budget exhaustion terminates and emits no unverified candidate.
- [ ] No E3/E6/E7 linkage; no term selection, no `klass`, no wire emission.
- [ ] Evidence/log/manifest/report committed and matching final green CI run.
- [ ] `REPORT/E5/C14-GENERATE-REPORT.md` committed.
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
  --title "E5 C14 GENERATE: closed-catalogue generator synthesis" \
  --body-file REPORT/E5/C14-GENERATE-REPORT.md
```

Rules:

- The **base branch is `h2-gates`**. Do not target `master`.
- The PR body must link the **authoritative green CI run ID and URL** and state that the committed evidence/log/manifest/report match that run.
- If a PR for this branch already exists, update it (push + edit the body) instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review; merging is a separate decision.
- Record the PR URL in `REPORT/E5/C14-GENERATE-REPORT.md` and in your final message. If no PR exists, the task is incomplete.

**Work until the checklist is satisfied by a green CI run with committed evidence/report, and the pull request against `h2-gates` is open — or a genuine blocker is proven and documented.**
