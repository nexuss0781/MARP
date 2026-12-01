# E4-GATE-REPORT

**Status: PASS**

MARP2-E4 MEASURE integrated gate; generated deterministically on 2026-12-01.

## Scope

E4-G closes C09 PROVENANCE, C10 SEGMENT, and C11 PROBE. It measures only; no E3/E5/E6/E7 object is linked. The gate uses C++20, the frozen E1 library, C09-C11, and H3's clean-room SHA-256 implementation.

## Acceptance checks

- deterministic fixed-seed E4 corpus, byte lengths and SHA-256 digests recorded;
- provenance SHA-256 cross-check against H3, exact input length, independent Gear scan, and stable seed;
- four segment builds per fixture (two at one worker and two at four workers), exact partition, S1-S5, and independent boundary/change-point/tree references;
- every leaf probed and re-probed with bit-identical fields; range containment and independent full byte scans for every verified Period;
- outside-range locality, including ChangePoint evidence locality; M-NAME tested under four path suffixes and a symlink;
- all probe kinds, eight bit planes, exact/sampled H2 and Repeat16, all stride candidates, fixed-point KATs and 1,000 entropy count vectors;
- each evidence row is PASS only when its complete check passes.

## Evidence

- Gate rows: `specs_and_reports/v2/gates/E4-G.tsv` (468 data rows).
- Deterministic log: `specs_and_reports/v2/logs/E4-G.log` (598 lines).
- Corpus: `specs_and_reports/v2/corpus/E4/corpus.tsv`; segmentation: `segments.tsv`.
- C11-owned `observations.tsv` is preserved byte-for-byte and included in the E4 manifest; E4-G recomputes/reproduces observations in-process rather than replacing C11's frozen corpus artifact.
- Manifest: `specs_and_reports/v2/evidence/E4/SHA256SUMS`.

## Result

All E4-G rows passed; E4 is frozen at the MEASURE boundary.
