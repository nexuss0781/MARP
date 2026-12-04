# E5-G status — PROVISIONAL (E5 not frozen)

| Field | Value |
|---|---|
| **Status** | **PROVISIONAL.** Merged as the integration base for the §12.3 corpus correction. E5 is **not frozen**. |
| **Merge** | PR #29 → `h2-gates`, merge commit `85cd870` (2026-12-04). |
| **Blocking correction** | §12.3 corpus conformance: `S-RANDCO` must be zero/text/gradient/random; `S-TRAP` must be five 1 MiB fixtures (traps 1–3 are currently 4 MiB). |
| **Correction prompt** | `MARP/SPECS/COMPONENTS/e5-structure/E5-G-CORRECTION-PROMPT.md` |
| **Superseded by** | The corrected `E5-G.tsv`, `E5-G.log`, `E5-G-verify.log`, `corpus/E5/*`, `evidence/E5/SHA256SUMS`, and `REPORT/E5/E5-GATE-REPORT.md` from a green CI run. |

The merged E5-G report and evidence describe the corpus as built. They are the
integration base for the correction and **must not be cited as a §12.3 PASS**.
The substantive candidate checks in the merged evidence remain valid for that
corpus; the corpus itself is what is being corrected.

When the correction lands with green CI, replace this file with a **PASS /
FROZEN** record that names the authoritative run and the corrected corpus SHAs.
Until then, any downstream gate that depends on E5-G is blocked on this file.
