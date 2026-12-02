# C15 — INDEX — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C15 `INDEX` (deterministic cross-segment reference index), sub-component 4 of 4 of **E5 STRUCTURE** (MARP v2).  
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.  
**Base:** Start from the latest **`h2-gates`** head (E1/E2/E4-G frozen; C12/C13/C14 landed/green or available per integration state; E3-G closed; H3 oracle and H4 fuzz green). Do **not** reimplement H1–H4 or E1–E4/C12–C14 semantics except minimal, justified integration fixes kept green in CI.  
**Depends on (frozen/required):** **E1, E2, E4** surfaces; C12–C14 candidate/verifier contracts. **E5 MUST NOT link E3, E6, E7.** Gate ordering requires **E4-G** PASS.  
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses.  
**Required outcome:** C15 is complete only when its **acceptance checklist is satisfied by a green GitHub Actions CI run** with implementation, tests, harness-written evidence/log/manifest, and report committed and pushed, **and a pull request is opened against `h2-gates` (§9)**. **E5-G is not claimed complete** by this prompt alone.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **Ordering:** C12 → C13 → C14 → **C15** → E5-G. The index stores verified fragments only; it never changes denotation.

---

## 1. Mission
Implement **C15 INDEX**: own cross-segment and cross-scale sharing through a deterministic reference index keyed by `(length, SHA-256)`.

1. **Entry (§5.4):** `RefEntry { Segment where; Ir fragment; }`. The index stores **earlier ranges and their already-verified fragments**, never node ids (a node id is meaningful only inside one `Ir`; each `Candidate.fragment` is self-contained).
2. **Exact duplicate:** return the earliest entry whose stored payload compares **byte-equal** to `window` (a digest hit is only a filter, never acceptance). The new candidate reuses that entry's `fragment` unchanged with `where` set to the new range, and is accepted only after §4.2 re-verifies it against the new range. Record the earlier range in `witness.a_begin` and the payload digest in `witness.sha256`.
3. **Near duplicate:** aligned windows of equal length; candidate is `Xor(base_fragment, Atom(residual))` where `residual = window ⊕ src[entry.where]` over the aligned offsets. Earlier bytes are read from the source, not stored twice. The residual is never assumed sparse. Verify like any other candidate; a near hit whose XOR does not expand exactly is dropped.
4. **Collisions:** a digest collision with unequal payload is **not merged**; both entries stay distinct, ordered by `(where.begin, length, sha256)`, and `exact` returns the first byte-matching entry or nothing.
5. **Determinism:** insertion order is segment begin, then candidate order; hash-map iteration is never used to order output. The index is per encode run, not per segment. Parallel search uses a frozen snapshot; insertion happens in the serial merge.
6. **Denotation:** removing the index changes only candidate availability and size, never any denotation (E5-I8).
7. **Budget/memory:** `index_candidates` (default `1<<16`); a memory cap exceeded yields `Limit` for near search while exact search continues.

C15 proposes candidates. It must **not** choose a root term, compare by cost, classify atoms, write wire, or translate to MAU.

---

## 2. Normative requirements (MARP2-E5 §4.1–§4.6, §5.4, §5.5–§5.6, §6, §8, §9)
- **Surface (align with project; exposed for gate isolation):**
  ```cpp
  struct RefEntry { Segment where; Ir fragment; };
  class RefIndex {
  public:
      Result<void> insert(const Candidate&);
      std::optional<RefEntry> exact(Source&, Segment, std::span<const u8>) const;
      std::vector<RefEntry> near(Source&, Segment, std::span<const u8>, u32) const;
      void clear();
  };
  ```
- **Candidate (§4.1):** `Segment where; Ir fragment; Origin origin; u8 family; Witness witness; bool verified; u64 est_bits;`.
- **Families (§4.6):** `IndexExact` 0 = duplicate reference; `IndexNear` 0 = aligned XOR reference.
- **Ordering (§4.4):** returned candidates sorted by `(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)`.
- **Invariants (§6):** E5-I1–E5-I12, especially I1 verification, I5 determinism, I8 index denotation, I12 no hash-only acceptance.
- **Errors (§9):** `Io`; `Invalid` malformed segment; failed candidates dropped and counted; digest collision retained distinctly; `Limit` on near-search memory cap after verified candidates are returned.
- **No FP/locale/clock/random/global mutable state.**

---

## 3. Execution model (local test + CI validation)
- **Local-first:** build/test locally, including 1-vs-4 thread determinism and serial-merge order.
- **CI-authoritative:** green GitHub Actions run with committed harness-generated evidence/log/manifest/report.
- **Isolation:** e.g. `engine/Makefile.c15` or e5 targets, `.github/workflows/e5-c15.yml`, `specs_and_reports/v2/gates/C15-INDEX.tsv`, `specs_and_reports/v2/logs/C15-INDEX.log`, `specs_and_reports/v2/evidence/C15/`, `REPORT/E5/C15-INDEX-REPORT.md`. No regressions.

---

## 4. Deliverables (follow repo conventions)
```text
include/mapr/e5/... or engine/include/...      (C15 surface as needed)
engine/src/e5/...                             (index implementation)
engine/tests/e5/...                           (tests)
engine/Makefile.c15 (or isolated e5 targets)
.github/workflows/e5-c15.yml
specs_and_reports/v2/gates/C15-INDEX.tsv
specs_and_reports/v2/logs/C15-INDEX.log
specs_and_reports/v2/evidence/C15/SHA256SUMS
REPORT/E5/C15-INDEX-REPORT.md
```
Strict flags, no build artifacts committed.

---

## 5. Test strategy and evidence (C15-focused)
- **Exact duplicate:** repeated region returns the earliest byte-equal entry; the reused fragment re-verifies on the new range; `witness.a_begin`/`sha256` correct.
- **Near duplicate:** shifted/aligned window with a small XOR residual yields a verified `Xor` candidate; a non-exact near hit is dropped.
- **Hash-only trap:** a constructed digest collision with unequal payload must not be merged and must not be accepted; `exact` returns the byte-equal entry or nothing.
- **Denotation:** disabling the index changes candidate availability/size only; all returned candidates still expand byte-exactly.
- **Determinism:** insertion order, two runs, and 1-vs-4 threads produce byte-identical sorted candidate sets; parallel queries use a frozen snapshot and serial insertion.
- **Budget/memory:** `index_candidates` cap and near-search memory cap behave as specified; no unverified candidate.
- **Evidence:** harness-written TSV/log/manifest committed.

---

## 6. Relationship to E5-G (do not overclaim)
- **C15 complete:** index implementation and C15 evidence green in CI.
- **Not complete:** integrated **E5-G** (full `S-*` corpus, zero false candidates, 99.9 % coverage, all families exercised incl. index exact/near, 1-vs-4 identical, `S-BUDGET`) — follow in E5-G.

---

## 7. Report (`REPORT/E5/C15-INDEX-REPORT.md`)
Include: (1) Environment/base/branch/CI run ID+URL, (2) Files changed/added (no E3/E6/E7 linkage), (3) Index key/insertion/query/collision/merge implementation, (4) Test/evidence results and determinism, (5) Spec readings/decisions, (6) Limitations and handoff to E5-G.

---

## 8. Acceptance checklist (green in CI)
- [ ] Builds warning-free; tests pass; no regressions.
- [ ] Index keyed by `(length, SHA-256)`, stores earlier ranges + verified fragments, never node ids.
- [ ] Exact duplicate requires byte-equal comparison; digest-only hits never accepted.
- [ ] Near duplicate produces aligned `Xor` + exact verification; non-exact hits dropped.
- [ ] Digest collision with unequal payload retained distinctly and never merged.
- [ ] Index insertion/merge deterministic; 1-vs-4 and two runs byte-identical; frozen snapshot for parallel queries.
- [ ] Removing the index changes only size, never denotation.
- [ ] No E3/E6/E7 linkage; no term selection, no `klass`, no wire emission.
- [ ] Evidence/log/manifest/report committed and matching final green CI run.
- [ ] `REPORT/E5/C15-INDEX-REPORT.md` committed.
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
  --title "E5 C15 INDEX: deterministic cross-segment reference index" \
  --body-file REPORT/E5/C15-INDEX-REPORT.md
```

Rules:

- The **base branch is `h2-gates`**. Do not target `master`.
- The PR body must link the **authoritative green CI run ID and URL** and state that the committed evidence/log/manifest/report match that run.
- If a PR for this branch already exists, update it (push + edit the body) instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review; merging is a separate decision.
- Record the PR URL in `REPORT/E5/C15-INDEX-REPORT.md` and in your final message. If no PR exists, the task is incomplete.

**Work until the checklist is satisfied by a green CI run with committed evidence/report, and the pull request against `h2-gates` is open — or a genuine blocker is proven and documented.**
