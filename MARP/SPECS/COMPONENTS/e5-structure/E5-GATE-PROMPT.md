# E5-G — STRUCTURE Gate — End-to-End Prompt (Local-first, CI-validated)

**Work item:** E5-G, the integrated gate for **E5 STRUCTURE** (MARP v2) — closes E5 after C12, C13, C14, C15 are complete.  
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.  
**Base:** Start from the latest **`h2-gates`** head that includes **C12 GRAMMAR, C13 TRANSFORM, C14 GENERATE, C15 INDEX** merged/green (or integrate them as part of this work only if necessary, with each meeting its obligations). E1/E2/E4-G frozen; E3-G closed; H3 oracle available.  
**Depends on (required):** **E0-G, E1-G, E2-G, E4-G** PASS with evidence (surfaces frozen). **H3 independent oracle** available for evaluation checks. **No E3/E6/E7 code linked into E5.**  
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses.  
**Required outcome:** E5-G is complete only when the **E5-G gate condition is satisfied by a green GitHub Actions CI run** with implementation/harness, gate-written evidence/logs/corpora/manifests, and report committed and pushed, **and a pull request is opened against `h2-gates` (§8)**. **E5-G freezes E5.**

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, and record the decision in the report.

> **This is the gate that makes E5 green.** C12–C15 prompts deliver components; E5-G delivers the integrated, measured PASS.

---

## 1. Mission (gate condition, §12.2)
On the structure corpus, **every accepted candidate expands byte-exactly to its declared source range — zero false candidates, including on adversarial traps — and every structured fixture family reaches at least 99.9 % structural coverage, with every sub-component family exercised and the candidate set identical across two runs and one versus four threads. One false candidate fails the gate.**

---

## 2. Execution model (local test + CI validation)
- **Local-first:** iterate locally (build, run gate, debug traps/coverage/determinism).
- **CI-authoritative:** green GitHub Actions run with matching committed evidence/logs/corpora/manifests/report is required. Push/fix until green.
- **Bounded runtime:** corpus is bounded by spec (4 MiB structures, 13 edge cases, 5 traps) — CI must complete in bounded time.
- **No partial pass:** one false candidate/missing family/missing evidence fails the gate (§12.6). No tolerance/retry.

---

## 3. Normative requirements (implement/verify per MARP2-E5 §12, §4–§11)
- **Preconditions (§12.1):** E0-G, E1-G, E2-G, E4-G PASS with evidence; H3 oracle available; no E3/E6/E7 linked into E5. If unmet => BLOCKED (never PASS).
- **Corpus (§12.3):** generate deterministically and record SHA-256 for every fixture (`corpus/E5/corpus.tsv`):
  - `S-ZERO` (4 MiB zeros), `S-TEXT` (4 MiB repeated 64 KiB printable text), `S-TILE` (4 MiB, 4 KiB tile repeated), `S-GRAD` (4 MiB affine), `S-COUNT` (4 MiB, affine step 3), `S-LFSR` (4 MiB pinned LFSR), `S-GRAM` (4 MiB nested 4 KiB base → 1 MiB unit, 1 mutation per MiB), `S-MIX` (4 MiB zero/text/gradient/counter quarters), `S-RAND` (10 × 1 MiB seeded random), `S-CODED` (1 MiB already entropy-coded), `S-RANDCO` (4 MiB zero/text/gradient/random quarters), `S-EDGE` (empty, 1, 2, 3, 7, 63, 64, 65, 4095, 4096, 4097, all `0xFF`, alternating), `S-TRAP` (5 × 1 MiB: periodic with one mismatch; affine with one bad byte; LFSR prefix plus mutation; near-duplicate shifted by one byte; repeated 16-byte block with a single break), `S-BUDGET` (`S-TILE` and `S-GRAM` under a 1 KiB grammar budget and a 64-candidate cap).
  - Structured families: `S-ZERO`, `S-TEXT`, `S-TILE`, `S-GRAD`, `S-COUNT`, `S-LFSR`, `S-GRAM`, `S-MIX`. `S-RAND`, `S-CODED`, `S-RANDCO`, `S-TRAP` carry **no coverage requirement**, only zero-false-candidate.
- **Procedure (§12.4):**
  1. Build E5, oracle, harness with `-O2 -Wall -Wextra -Werror`.
  2. Generate `S-*`, write `corpus.tsv` (id, length, SHA-256).
  3. Run `discover` on every fixture at effort 5, `threads=1` and `threads=4`, twice each.
  4. For every returned candidate: require `where` inside input and segment; `check_well_formed` and `check_canonical`; `ℓ(fragment) = where length`; evaluate with H3 and compare byte-for-byte with `source[where]`; require `verified = true`. Any failure is a false candidate and fails immediately.
  5. On `S-TRAP`, require zero false candidates. A candidate may be absent; a wrong candidate may not exist.
  6. Compute structural coverage per structured family: require `covered · 1000 >= 999 · L` (99.9 %), record exact numerator/denominator.
  7. Compare full candidate sets across the four runs: identical sorted keys and identical fragments.
  8. Re-run `S-BUDGET` with forced tiny budget: terminate within budget, no unverified candidate, no crash.
  9. Coverage counters: grammar byte rule, grammar bit-plane attempt (success or recorded discard), each transform family, each generator family, index exact hit, index near hit, at least one dropped candidate, at least one budget overflow. Any missing family must be named with a structural reason; an unexplained zero fails.
  10. One row per check; PASS only if every row is PASS.
- **Evidence (§12.5):** `specs_and_reports/v2/gates/E5-G.tsv`, `specs_and_reports/v2/logs/E5-G.log`, `specs_and_reports/v2/logs/E5-G-verify.log`, `specs_and_reports/v2/corpus/E5/corpus.tsv`, `specs_and_reports/v2/corpus/E5/candidates.tsv`, `specs_and_reports/v2/corpus/E5/coverage.tsv`. `candidates.tsv` records fixture, `where`, origin, family, fragment SHA-256, witness SHA-256, verdict; `coverage.tsv` records covered bytes, total bytes, Q24.24 coverage per fixture. `E5-G.tsv` columns: `check fixture item_id input_sha256 expected actual verdict log`. No hand-edited values.
- **Fail conditions (§12.6):** any false candidate; any well-formedness/canonicality/length failure; any thread/run dependence; any structured family below 99.9 %; any missing family without a structural reason; any budget run emitting an unverified candidate, crashing, or failing to terminate; any index path changing denotation; missing corpus row/log; hand-edited TSV; non-zero exit from any stage. No tolerance/retry/partial pass.

---

## 4. Isolation / non-regression
- No E3/E6/E7 linked into E5; no selection/MDL/klass/wire emission.
- Do not break H1–H4, E1–E4, C03–C15, E2-G/E3-G/E4-G implementations/evidence/workflows except minimal, justified, compatible fixes kept green in CI and documented.
- Isolated gate workflow/targets (e.g. `engine/Makefile.e5` or e5-g targets, `.github/workflows/e5-gate.yml`) without breaking existing workflows. Strict flags, no build artifacts committed.

---

## 5. Deliverables
```text
(engine/include & engine/src & engine/tests for E5 as needed/integrated)
engine/Makefile.e5 or isolated e5-g targets
.github/workflows/e5-gate.yml
specs_and_reports/v2/gates/E5-G.tsv
specs_and_reports/v2/logs/E5-G.log
specs_and_reports/v2/logs/E5-G-verify.log
specs_and_reports/v2/corpus/E5/corpus.tsv
specs_and_reports/v2/corpus/E5/candidates.tsv
specs_and_reports/v2/corpus/E5/coverage.tsv
specs_and_reports/v2/evidence/E5/SHA256SUMS (and manifests as appropriate)
REPORT/E5/E5-GATE-REPORT.md
```

---

## 6. Report (`REPORT/E5/E5-GATE-REPORT.md`)
Include: (1) Environment/base/branch/authoritative CI run ID(s)+URL(s), (2) Preconditions and component state (C12–C15/H3), (3) Files changed/added and boundary confirmations (no E3/E6/E7 linkage, no regressions), (4) Corpus identities and counts, (5) Results for candidate verification (zero false), traps, structured coverage with exact numerators, 1-vs-4/two-run identity, budget behaviour, coverage counters (every family), index exact/near, (6) Spec readings/decisions/limitations (bit-plane discards, LFSR bound, coverage scope), (7) Evidence summary/manifest, (8) Clear **E5-G PASS** (all rows PASS) or BLOCKED/FAIL with reasons.

---

## 7. Acceptance checklist (CI-authoritative)
- [ ] Preconditions satisfied/recorded; no E3/E6/E7 linked into E5.
- [ ] Builds warning-free; tests pass; no regressions.
- [ ] Corpus generated deterministically with recorded SHA-256.
- [ ] Every candidate verified byte-exactly (H3 evaluator); zero false candidates including `S-TRAP`.
- [ ] Every structured family reaches `covered · 1000 >= 999 · L`; exact numerator/denominator recorded.
- [ ] Candidate sets identical across two runs and 1-vs-4 threads (sorted keys + fragments).
- [ ] `S-BUDGET` terminates within budget with no unverified candidate and no crash.
- [ ] Coverage counters complete (grammar byte/bit-plane, all transform families, all generator families, index exact/near, dropped, overflow); unexplained zeros absent.
- [ ] Index never changes denotation; no hash-only acceptance.
- [ ] No E3/E6/E7 linkage; no selection/MDL/klass/wire.
- [ ] Evidence/logs/corpora/manifests/report committed and matching final green CI run(s).
- [ ] `REPORT/E5/E5-GATE-REPORT.md` committed stating **E5-G PASS**.
- [ ] Pull request opened against `h2-gates`; URL recorded in the report.

---

## 8. Open the pull request (mandatory — the gate is not closed without it)

Finishing the gate and evidence is **not** completion. After the final green CI run, with every evidence/log/corpus/manifest/report file committed and pushed to your working branch, you **MUST** open a pull request against **`h2-gates`**.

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
  --title "E5-G: integrated STRUCTURE gate PASS" \
  --body-file REPORT/E5/E5-GATE-REPORT.md
```

Rules:

- The **base branch is `h2-gates`**. Do not target `master`.
- The PR body must link the **authoritative green CI run ID(s) and URL(s)** and state that the committed gate TSV/logs/corpus/manifests/report match that run.
- If a PR for this branch already exists, update it (push + edit the body) instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review; merging is a separate decision.
- Record the PR URL in `REPORT/E5/E5-GATE-REPORT.md` and in your final message. If no PR exists, E5-G is not complete.

**E5-G is complete only when the gate condition is satisfied by green CI with committed evidence, and the pull request against `h2-gates` is open. This freezes E5.**
