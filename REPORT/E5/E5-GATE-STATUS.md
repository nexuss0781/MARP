# E5-G Gate Status

- **Status:** **PASS / FROZEN**
- **Pull request:** [#30](https://github.com/nexuss0781/MARP/pull/30), `arena/f619c401-marp` → `h2-gates`.
- **Authoritative CI:** run [47304100439](https://github.com/nexuss0781/MARP/actions/runs/47304100439) on `5cd59b7` — full build, two byte-identical generations, earlier manifests, committed evidence.
- **Supersedes:** Provisional E5-G merge `85cd870` (PR #29), whose corpus did not match §12.3 for `S-RANDCO` and `S-TRAP-TILE` / `S-TRAP-AFFINE` / `S-TRAP-LFSR`.
- **Corpus:** 38 fixtures, `54 546 639` bytes (`specs_and_reports/v2/corpus/E5/corpus.tsv`).
- **Corrected §12.3 SHAs:**
  - `S-RANDCO` (4 MiB, zero/text/gradient/random): `f16455153c84c71502fda7e0d35ccb926e0b45e623f9a53c4c75842eab76c626`
  - `S-TRAP-TILE` (1 MiB): `ae35ce63c3f306d673ae971c9d96403f836187c8a17d54d83fc45b4a0f29fefa`
  - `S-TRAP-AFFINE` (1 MiB): `8e9641ad5affe3f7562b812d2ed06a419dad719ca843f93427f819a1af7661be`
  - `S-TRAP-LFSR` (1 MiB): `e3f479f6e3c502cc5ce18e5c7f003259ced05ced59901b7eba45078d30552492`
  - `S-TRAP-SHIFT` (1 MiB): `c51c5b59d99231d00b7ba10ce3193157b8d984bb280ebb3319a09c78bb108c6e`
  - `S-TRAP-BLOCK16` (1 MiB): `474b004d0c4b47ac403341d971499e8dc4c980035313b571ddbea25ddfddd04c`
- **Gate Evidence:** `specs_and_reports/v2/gates/E5-G.tsv` — 290 rows, 290 `PASS` (including `corpus.size`, `corpus.randco.quarters`, `corpus.trap.sizes`, `corpus.trap.defects`).
- **Candidates:** `specs_and_reports/v2/corpus/E5/candidates.tsv` — 91 192 rows, all `PASS`.
- **Manifest:** `specs_and_reports/v2/evidence/E5/SHA256SUMS` — 19 files verified (`sha256sum -c` and `e5g_gate --verify` both `PASS`).
