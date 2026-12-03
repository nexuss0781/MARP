# C12-FIX — GRAMMAR non-zero segment offsets — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C12-FIX, a correctness fix to the already-merged **C12 GRAMMAR** (E5 STRUCTURE). This is not a new component and not an E5-G claim. It must land before **E5-G**.  
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.  
**Base:** Start from the latest **`h2-gates`** head (at least `e9b21fb`, after the C13 and C14 merges). Do **not** branch from an older C12-only commit.  
**Depends on (frozen/required):** **E1, E2, E4** surfaces; C12, C13, C14 merged and green. **E5 MUST NOT link E3, E6, E7.**  
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses.  
**Required outcome:** C12-FIX is complete only when the bug below is fixed, regression tests and gate rows prove it, C12 evidence/manifest/report are regenerated, CI is green with committed evidence, **and a pull request is opened against `h2-gates` (§7)**.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **This is a surgical correctness fix.** Do not reimplement C12, do not redesign induction, and do not change candidate semantics for zero-based segments.

---

## 1. The bug (confirmed, with evidence)

**Symptom:** `induce(Source&, const Segment&, ...)` is only correct when `segment.begin == 0`. For a segment that starts later in the source, it either drops valid candidates or can emit candidates whose `where` lies outside the requested segment.

**Root cause:** two different offset conventions are mixed.

1. `engine/src/e5/e5_grammar.cpp`, `induce_impl` reads the segment correctly at `source.read(segment.begin, ...)`, but the drafts store offsets **relative to the segment**:
   - byte-token path: `draft.begin = byte_pass.final_offsets[i];`
   - bit-plane path: `draft.begin = first.final_offsets[i];`
   These offsets are 0-based within the bytes that were read for the segment.
2. The same file's `verify_candidate(Source&, const Segment&, const Draft&, ...)` treats `draft.begin` as an **absolute source offset**:
   - `source.read(BigInt(draft.begin), ...)`
   - `CompareSink sink(source, draft.begin, draft.length);`
   - `candidate.where.begin = BigInt(draft.begin);`
   - `candidate.witness.a_begin = BigInt(draft.begin);`

So for `segment.begin = 4096` and a draft at relative offset `128`, verification reads source byte `128`, not byte `4224`. Usually the expansion comparison fails and the candidate is silently dropped. Worse, if the bytes before the segment happen to match the segment bytes, verification can pass and return a candidate with `where = [128, 128 + len)`, which is **outside the requested segment**. That violates E5-I1 (exact expansion) and E5-I3 (range containment).

**Recorded by C14:** `REPORT/E5/C14-GENERATE-REPORT.md` R9/R12 documents the workaround C14 uses (run C12 on a zero-based view, then shift ranges by the segment begin). That workaround is valid and must keep working; it is not the fix.

**Why now:** E5-G's `discover` will call grammar induction on measured segments, which are not guaranteed to start at 0. E5-G must not inherit a known offset bug or depend on every caller remembering the workaround.

---

## 2. Required behaviour

For every valid segment with `0 <= segment.begin <= segment.end <= source.size()`:

1. Every returned candidate has an **absolute** range:
   `segment.begin <= candidate.where.begin <= candidate.where.end <= segment.end`.
2. `candidate.fragment.total_length == candidate.where.end - candidate.where.begin`.
3. `eval_stream(candidate.fragment)` equals the source bytes at `[candidate.where.begin, candidate.where.end)` byte for byte.
4. `candidate.verified == true` only after the §4.2 predicate passes; failed drafts are dropped and counted, never returned.
5. Witness ranges are absolute and inside the segment in the same sense.
6. **Zero-based segments keep byte-identical output.** Existing C12 fixtures, candidate keys, ordering, budgets, stats, witnesses, and canonical forms must not change for `segment.begin == 0`.
7. Exactly **one** offset translation happens. Do not shift in both `induce_impl` and `verify_candidate`.

The same behaviour is required for byte-token drafts (families 0 and 2) and bit-plane drafts (family 1).

---

## 3. Implementation guidance (choose the minimal fix)

Preferred minimal fix, in `induce_impl`:

- Convert `segment.begin` to `u64` once with checked conversion. If it is not representable, return `MeasureCode::Limit` (consistent with the existing offset handling); do not truncate.
- Translate each draft offset to an absolute source offset with checked addition:
  `draft.begin = segment_begin_u64 + final_offsets[i]`.
- Apply the translation to **both** draft creation sites (byte-token and bit-plane).
- Keep `verify_candidate`'s absolute-offset convention unchanged; it then reads, compares, and emits the correct `where`.
- Document `Draft.begin` as an **absolute source offset** so the convention is explicit.

Acceptable alternative: keep drafts relative and add `segment.begin` inside the draft-verification path only, using checked arithmetic. If you choose this, ensure the witness and `candidate.where` are absolute and that no other caller double-shifts.

Do **not**:

- change the public `verify_candidate(Source&, const Candidate&)` overload;
- change candidate families, ordering, budgets, stats, or witness fields;
- modify C13 or C14 source, evidence, manifests, or reports;
- touch E1/E2/E4 frozen surfaces;
- add `discover`, selection, `klass`, wire emission, or MAU translation.

**C14 compatibility:** C14 passes a zero-based `SpanSource` view and a zero-based `Segment` to `induce`, then shifts results by `b_begin`. After this fix, a zero-based segment still produces zero-based offsets, so C14's shift remains correct with no C14 edits. Verify this in the tests.

---

## 4. Regression tests and gate evidence

### 4.1 Unit tests (`engine/tests/e5/e5_c12_grammar_test.cpp`)

Add at least:

1. **Non-zero segment, distinct prefix:** source = unrelated prefix bytes + a phrase-structured payload; segment = the payload range (begin > 0). Require at least one candidate, every `where` inside the segment, every fragment expanding exactly to the source at `where`, and `verified == true`.
2. **Non-zero segment, adversarial equal prefix:** prefix bytes equal to the payload's first bytes, so a wrong-offset read could accidentally pass. Require candidates' `where` to remain inside the segment (this is the regression that catches the silent wrong-range emission).
3. **Bit-plane path at a non-zero begin:** if an expressible aligned bit-plane rule exists, require its candidate to be inside the segment and exact; if no expressible rule exists, require the documented discard reason and assert that no candidate escapes the segment.
4. **Budget/limit at a non-zero begin:** a tiny grammar budget still terminates, returns only verified in-segment candidates, and does not crash.
5. **Zero-based regression:** existing outputs remain identical (candidate keys, ordering, witnesses) for a zero-based control.

### 4.2 Gate (`engine/src/e5/c12_gate.cpp` + committed evidence)

- Add a deterministic non-zero-offset fixture (for example `C12-OFFSET`) with a recorded input SHA-256, and rows that independently verify:
  - every candidate `where` is inside the requested segment;
  - independent expansion equals `source[where]`;
  - byte-token family coverage, and bit-plane coverage or a recorded structural discard;
  - determinism across two runs and 1-vs-4 threads;
  - a tiny-budget run at the non-zero offset.
- Regenerate, do not hand-edit:
  - `specs_and_reports/v2/gates/C12-GRAMMAR.tsv`
  - `specs_and_reports/v2/logs/C12-GRAMMAR.log`
  - `specs_and_reports/v2/evidence/C12/SHA256SUMS`
- `c12_gate --verify` must pass, and the CI regenerate + `git diff --exit-code` step must prove the committed evidence is byte-identical.

### 4.3 Report

Update `REPORT/E5/C12-GRAMMAR-REPORT.md` with a **C12-FIX** section:

- the bug and root cause (relative vs absolute offsets);
- the exact fix and the files changed;
- the new tests/gate rows and their results;
- the authoritative green CI run ID + URL;
- a note that C14 R12's workaround remains compatible, and that E5-G may now pass real segments directly;
- no E5-G claim.

### 4.4 CI and non-regression

- Build strict: `-std=c++20 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`.
- Run C12 tests, sanitizers (ASan/UBSan), determinism (two runs and 1-vs-4 threads), and isolation.
- Confirm all prior evidence manifests still verify, including C12, C13, C14, E1–E4, E2-G, E3-G, H1, H3, H4.
- The authoritative C12 workflow (`.github/workflows/e5-c12.yml`) must be green with the committed evidence.

---

## 5. Files you may change

Expected:

```text
engine/src/e5/e5_grammar.cpp
engine/src/e5/c12_gate.cpp
engine/tests/e5/e5_c12_grammar_test.cpp
REPORT/E5/C12-GRAMMAR-REPORT.md
specs_and_reports/v2/gates/C12-GRAMMAR.tsv
specs_and_reports/v2/logs/C12-GRAMMAR.log
specs_and_reports/v2/evidence/C12/SHA256SUMS
```

Only if strictly required by the new gate rows or API documentation:

```text
include/mapr/e5/e5_grammar.hpp
engine/Makefile.c12
.github/workflows/e5-c12.yml
```

Do **not** change C13/C14 files or evidence. Do not change E1/E2/E4. No E3/E6/E7 linkage. No build artifacts committed.

---

## 6. Acceptance checklist (green in CI)

- [ ] `induce` on a non-zero segment returns only candidates inside `[segment.begin, segment.end]` with exact absolute expansion.
- [ ] Both byte-token and bit-plane draft paths use one consistent offset convention.
- [ ] Zero-based output is unchanged (existing C12 evidence rows and candidate keys stay identical).
- [ ] New non-zero and adversarial-prefix regression tests pass, including bit-plane coverage or a recorded discard.
- [ ] New gate rows are harness-generated and independently verified; no hand edits.
- [ ] `C12-GRAMMAR.tsv`, `.log`, `SHA256SUMS`, and the report are regenerated and committed.
- [ ] `c12_gate --verify` passes; CI regenerate + diff is clean.
- [ ] Strict build, tests, sanitizers, determinism, and isolation pass; all prior manifests verify.
- [ ] No C13/C14/E1/E2/E4/E3/E6/E7 changes; no `discover`, selection, `klass`, or wire.
- [ ] Pull request opened against `h2-gates`; URL recorded in the report.

---

## 7. Open the pull request (mandatory — the work is not done without it)

Finishing the fix and evidence is **not** completion. After the final green CI run, with every evidence/log/manifest/report file committed and pushed to your working branch, you **MUST** open a pull request against **`h2-gates`**.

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
  --title "C12 FIX: non-zero segment offsets in grammar induction" \
  --body-file REPORT/E5/C12-GRAMMAR-REPORT.md
```

Rules:

- The **base branch is `h2-gates`**. Do not target `master`.
- The PR body must link the **authoritative green CI run ID and URL** and state that the committed evidence/log/manifest/report match that run.
- If a PR for this branch already exists, update it (push + edit the body) instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review.
- Record the PR URL in `REPORT/E5/C12-GRAMMAR-REPORT.md` and in your final message. If no PR exists, the task is incomplete.

**Work until the checklist is satisfied by a green CI run with committed evidence/report, and the pull request against `h2-gates` is open — or a genuine blocker is proven and documented.**
