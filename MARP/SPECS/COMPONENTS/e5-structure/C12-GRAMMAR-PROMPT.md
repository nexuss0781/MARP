# C12 — GRAMMAR — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C12 `GRAMMAR` (phrase induction and exact desugaring), sub-component 1 of 4 of **E5 STRUCTURE** (MARP v2).  
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.  
**Base:** Start from the latest **`h2-gates`** head (E1/E2/E4-G PASS/frozen; E3-G closed; H3 oracle and H4 fuzz green). Do **not** reimplement H1–H4 or E1–E4 semantics except minimal, justified integration fixes kept green in CI.  
**Depends on (frozen/required):** **E1, E2, E4** surfaces (E4 `Segment`/`Provenance`/`Observation`; E2 term construction/canonicality/length/eval). **E5 MUST NOT link E3, E6, E7.** Gate ordering requires **E4-G** PASS with committed evidence.  
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses.  
**Required outcome:** C12 is complete only when its **acceptance checklist is satisfied by a green GitHub Actions CI run** with implementation, tests, harness-written evidence/log/manifest, and report committed and pushed. **E5-G is not claimed complete** by this prompt alone (C13, C14, C15 and integrated E5-G remain).

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **Ordering:** C12 → C13 → C14 → C15 → E5-G. Grammar candidates feed the shared verifier; no sub-component may select.

---

## 1. Mission
Implement **C12 GRAMMAR**: induce phrase structure over byte tokens and bit-plane tokens, then desugar every rule into the existing term algebra and verify it byte-for-byte.

1. **Token alphabets (§5.1):** byte tokens = the segment bytes; bit-plane tokens = 8 sequences `plane_j[i] = (b[i] >> j) & 1`.
2. **Induction (Re-Pair/Sequitur-equivalent):** count adjacent pairs, choose the most frequent pair with count `>= 3`; ties break by lexicographic pair order; replace every non-overlapping occurrence left-to-right with a new rule symbol; repeat until no pair reaches threshold or `grammar_rules`/`grammar_tokens` is exhausted. Sequitur is allowed only if it yields the same deterministic rule set for the same input.
3. **Desugaring:** emit a rule only as `Concat` of child nodes, or `Repeat(child, q, r)` when the repetition is exact, or a shared DAG node id for an identical subterm. The wire has no grammar node.
4. **Bit-plane limit:** a bit-plane rule is admissible only when it desugars to byte-level `Concat`/`Repeat`/`Xor`/`Interleave` and expands exactly. A rule that cannot be expressed is **discarded**, never approximated; record the discard with a structural reason.
5. **Verification (§4.2, §5.5):** every candidate passes `check_well_formed`, `check_canonical`, `ℓ(fragment) = where length`, and `eval_stream(fragment) = source[where]` before it enters the result. `verified = true` is set only by this predicate.
6. **Budget (§4.3, §5.6):** every trial consumes a ledger unit before running; exhaustion stops induction and returns only already-verified candidates, never a partial rule.

C12 proposes candidates. It must **not** choose a root term, compare by cost, classify atoms, write wire, or translate to MAU.

---

## 2. Normative requirements (MARP2-E5 §4.1–§4.6, §5.1, §5.5–§5.6, §6, §8, §9)
- **Surface (align with project; `discover` is the only public entry, C12 is exposed for gate isolation):**
  ```cpp
  Result<std::vector<Candidate>> induce(Source&, const Segment&, const Policy&);
  ```
- **Candidate (§4.1):** `Segment where; Ir fragment; Origin origin; u8 family; Witness witness; bool verified; u64 est_bits;` with `fragment` denoting exactly `source[where.begin, where.end)`.
- **Families (§4.6):** `Grammar` family 0 = byte-token Re-Pair rule; 1 = bit-plane rule, desugared; 2 = shared phrase.
- **Ordering (§4.4):** return sorted by `(where.begin, where.end, origin, family, canonical_key(fragment), witness.sha256)`; total and independent of discovery order, thread count, and map iteration.
- **Invariants:** E5-I1–E5-I12 (especially I1 verification, I2 length equality, I3 range containment, I4 total order, I5 determinism, I9 no partial candidate, I11 no `klass`/wire, I12 no hash-only acceptance).
- **Errors (§9):** `Io` unreadable; `Invalid` malformed segment input; failed candidates are dropped and counted, never returned with `verified = false`; `Limit` after the candidate cap with all found candidates verified.
- **No FP/locale/clock/random/global mutable state.**

---

## 3. Execution model (local test + CI validation)
- **Local-first:** build/test locally (`make`, `g++`, sanitizers), including 1-vs-4 thread determinism.
- **CI-authoritative:** final acceptance requires a **green GitHub Actions run** on your pushed branch with committed, harness-generated evidence/log/manifest/report. Push, fix, repeat until green.
- **Isolation:** isolated paths/workflow/targets (e.g. `engine/Makefile.c12` or e5 targets, `.github/workflows/e5-c12.yml`, `specs_and_reports/v2/gates/C12-GRAMMAR.tsv`, `specs_and_reports/v2/logs/C12-GRAMMAR.log`, `specs_and_reports/v2/evidence/C12/`, `REPORT/E5/C12-GRAMMAR-REPORT.md`). Do not break H1–H4/E1–E4/C03–C11/E2-G/E3-G/E4-G workflows or evidence.

---

## 4. Deliverables (follow repo conventions)
```text
include/mapr/e5/... or engine/include/...      (C12 surface as needed)
engine/src/e5/...                             (grammar induction/desugaring implementation)
engine/tests/e5/...                           (tests)
engine/Makefile.c12 (or isolated e5 targets)
.github/workflows/e5-c12.yml
specs_and_reports/v2/gates/C12-GRAMMAR.tsv
specs_and_reports/v2/logs/C12-GRAMMAR.log
specs_and_reports/v2/evidence/C12/SHA256SUMS
REPORT/E5/C12-GRAMMAR-REPORT.md
```
Build strict: `-Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`. No build artifacts committed.

---

## 5. Test strategy and evidence (C12-focused)
- **Correctness:** construct inputs with known phrase structure (nested repeats, shared phrases, bit-plane patterns) and require the induced rules to expand byte-exactly.
- **Bit-plane:** at least one expressible bit-plane case succeeds; at least one non-expressible case is discarded with a recorded reason.
- **Desugaring:** no grammar-specific node appears in any fragment; `Concat`/`Repeat`/shared ids only; `check_well_formed`/`check_canonical` pass.
- **Determinism:** pair tie-breaking, two runs, and 1-vs-4 threads produce byte-identical sorted candidate sets.
- **Budget:** forced tiny `grammar_rules`/`grammar_tokens` terminates and returns only verified candidates; overflow recorded.
- **Evidence:** harness-written TSV/log/manifest committed. Record environment, commands, counts, PASS/FAIL/BLOCKED.

---

## 6. Relationship to E5-G (do not overclaim)
- **C12 complete:** grammar induction/desugaring and C12 evidence green in CI.
- **Not complete:** C13 TRANSFORM, C14 GENERATE, C15 INDEX, and integrated **E5-G** (full `S-*` corpus, zero false candidates, 99.9 % structural coverage, all families exercised, 1-vs-4 identical) — follow in later prompts.

---

## 7. Report (`REPORT/E5/C12-GRAMMAR-REPORT.md`)
Include: (1) Environment/base/branch/CI run ID+URL, (2) Files changed/added (no E3/E6/E7 linkage, no regressions), (3) Induction/desugaring/budget implementation and constants, (4) Test/evidence results and determinism, (5) Spec readings/decisions (including bit-plane discards), (6) Limitations and handoff to C13/E5-G.

---

## 8. Acceptance checklist (green in CI)
- [ ] Builds warning-free under required flags; tests pass; no regressions.
- [ ] `induce` implements byte-token and bit-plane induction per §5.1, with deterministic pair selection and bounded budgets.
- [ ] Every returned candidate expands byte-exactly; `verified = true` only by the §4.2 predicate; dropped candidates counted and never returned.
- [ ] Desugaring uses only `Concat`/`Repeat`/shared ids; non-expressible bit-plane rules are discarded, not approximated.
- [ ] Candidate set is sorted per §4.4 and identical across runs and 1-vs-4 threads.
- [ ] No E3/E6/E7 linkage; no term selection, no `klass`, no wire emission.
- [ ] Evidence/log/manifest/report committed and matching final green CI run.
- [ ] `REPORT/E5/C12-GRAMMAR-REPORT.md` committed.

**Work until the checklist is satisfied by a green CI run with committed evidence/report, or a genuine blocker is proven and documented.**
