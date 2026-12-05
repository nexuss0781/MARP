# C17 CLASSIFY report

## 1. Environment and authority

Environment: C++20; strict -O2 -Wall -Wextra -Werror
Base branch: h2-gates
Head SHA: c27bf738f1d4a2f8b5a7d43c0344cecc8891ef4b
Authoritative CI run ID: 47493802739
Authoritative CI run URL: https://github.com/nexuss0781/MARP/actions/runs/47493802739
Pull request URL: https://github.com/nexuss0781/MARP/pull/33

C17 is the classification component only. It does not claim E6-G.

## 2. Implementation and extraction

Added or changed: `e6_classify.hpp`, the C17 classifier and diagnostic header, the deterministic KAT cases, the isolated gate, the standalone test, `Makefile.c17`, the C17 workflow, the amended specifications, and the gate-generated evidence, manifest, and report.

The classifier, KAT case generator, test shape, and official corpus were extracted from PR #32 (`arena/9f2bebc8-marp`, prototype commit `c1a0742`), then made C17-only. The prototype's `size_boundary.hpp`, selector, planner, cost helper, preflight and integrated harness were deliberately left behind. The plugin header and all E3/E5/E6-G/E7 machinery are also excluded.

## 3. Decision list, numbering, and statistics

Class numbering is fixed: `OPAQUE=0`, `SPARSE=1`, `LOW_ENTROPY=2`, `PERIODIC_RESIDUAL=3`, `TEXTUAL=4`, `NUMERIC_PLANE=5`, `CODE_LIKE=6`, `TOKEN_STREAM=7`. Empty spans return `OPAQUE`; an empty span is outside the atom domain because E3 rejects empty atoms.

The first-match list is: `SPARSE` when `zero_q24 >= 2^23`; `OPAQUE` when `H1_q24*10 >= 79*2^24`; `TEXTUAL` when `printable_q24*10 >= 9*2^24` and `diversity_q24 >= 2^23`; `NUMERIC_PLANE` when `skew_q24 >= 2^23` and (`H0_q24 <= 4*2^24` or `stride_gain_q24 >= 2^23`); `LOW_ENTROPY` when `H0_q24 <= 4*2^24`; `CODE_LIKE` when `H2_q24 <= 6*2^24` and `repeat16_q24*20 >= 2^24`; `PERIODIC_RESIDUAL` when `repeat16_q24 >= 2^22` and `period=N`; `TOKEN_STREAM` when `H1_q24*2 <= 13*2^24` and `repeat16_q24*10 >= 2^24`; otherwise `OPAQUE`.

`H0`, `H1`, and `H2` use E4's fixed-point logarithm and final-floor count conventions. H1 uses adjacent byte pairs; H2 uses adjacent trigrams and the exact 16-window by 64 KiB sampling rule above 2 MiB. `zero`, `printable`, `diversity`, `skew`, `stride_gain`, and `repeat16` are floor ratios in Q24.24. `period` is E4's fully verified smallest period, with `N` meaning no nontrivial period. All accumulators and comparisons are integer-only.

## 4. Official KAT

| id | length | SHA-256 | intended | actual | verdict |
|---|---:|---|---:|---:|---|
| `C-KAT-0` | 4096 | `3adbfa69fd116c1106a2cbf3307d45de5b0a4348dcc470107ef192c50f5e36b8` | 0 (`OPAQUE`) | 0 (`OPAQUE`) | PASS |
| `C-KAT-1` | 4096 | `ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7` | 1 (`SPARSE`) | 1 (`SPARSE`) | PASS |
| `C-KAT-2` | 4096 | `f3c6c57d36f3110334057113e658127b91db563748c5dbd4112475bd4f65749b` | 2 (`LOW_ENTROPY`) | 2 (`LOW_ENTROPY`) | PASS |
| `C-KAT-4` | 4096 | `42f693ba2e3cbf5363ea1901fe680dae9255b2cf75782a26b4bb3ac5a605f302` | 4 (`TEXTUAL`) | 4 (`TEXTUAL`) | PASS |
| `C-KAT-5` | 4096 | `74af7f7ffef2a3c11767a564cc06074e8257c8a9bb38ff686c71d8bafb3290d2` | 5 (`NUMERIC_PLANE`) | 5 (`NUMERIC_PLANE`) | PASS |
| `C-KAT-6` | 4096 | `7ffaaf76377cad092ff8ee30c3864ba9195d6dd5e6708d6aacfb995580569b5b` | 6 (`CODE_LIKE`) | 6 (`CODE_LIKE`) | PASS |
| `extended-3` | 1011472 | `d18670db08aac9292e230af1345b3b17dfee748004ee73b250bb9f7ad49ceea7` | 3 (`PERIODIC_RESIDUAL`) | 3 (`PERIODIC_RESIDUAL`) | PASS |
| `extended-7` | 781472 | `0ec81396ebc0523048b78ff5480824bd7f12c4b0b6e5571f518be5f2de7b34b1` | 7 (`TOKEN_STREAM`) | 7 (`TOKEN_STREAM`) | PASS |

The six ordinary witnesses are exactly 4096 bytes. `extended-3` is the 1,011,472-byte `PERIODIC_RESIDUAL` witness and `extended-7` is the 781,472-byte `TOKEN_STREAM` witness; both are below the 1 MiB atom cap. They are witnesses, not global minimum claims.

## 5. Retained 4 KiB defect evidence

| id | length | SHA-256 | intended | actual | verdict |
|---|---:|---|---:|---:|---|
| `C-KAT-3` | 4096 | `ddf917c77b299a388a4dc3654a341e69f1cd723017b4aa8bb8e8ae84541dd24e` | 3 (`PERIODIC_RESIDUAL`) | 6 (`CODE_LIKE`) | BLOCKED |
| `C-KAT-7` | 4096 | `54ff04c7f749ac77237d20c61ec59fb18d66e81c4f235c80394daa29689385af` | 7 (`TOKEN_STREAM`) | 6 (`CODE_LIKE`) | BLOCKED |

For a 4096-byte cyclic-trigram witness, stationary adjacent marginals and the chain rule give `3*H(X3|X1,X2) <= H(X1,X2,X3) <= log2(4096) = 12`. The linear estimator omits two observations; its unnormalised conditional entropy cannot increase, so `H2 <= 4*4096/4094`. E4 Q24.24 arithmetic is strictly below the 6-bit cutoff. The earlier `CODE_LIKE` repeat rule then captures the 4 KiB attempts as actual class 6. Therefore classes 3 and 7 are unreachable at this length under the unchanged decision list. These attempts stay BLOCKED defect evidence and are never relabeled or counted as official rows.

## 6. Purity, order, and exact statistics

The repeat log records `label_first`, `label_second`, H0/H1/H2, the Q24.24 fractions, repeat density, period, and the reversed-order label for every official payload. Two calls and reversed order agree: PASS. The H2 sampling flag is `0` for both extended witnesses because both remain below 2 MiB.

## 7. Isolation and handoff

The C17 library links only the frozen E1 arithmetic/digest support reached through E4 and the frozen E4 segment/probe helpers. It has no E3, E5, selector, planner, plugin, E7, H3, or integrated harness linkage. It has no wire, term, command-line, MAU, clock, locale, environment, randomness, filesystem, filename, extension, or media-type dependence, and contains no floating point. The gate may write evidence; the pure library does not.

Final classification is a post-canonicalisation responsibility for E6-G. C17 supplies only the pure payload decision. C16 SELECT reintroduces its own cost helper; C17 neither selects nor plans, encodes, decodes, validates wire, writes a file, parses a command line, translates to MAU, or loads a plugin. C17 does not claim E6-G.

## 8. Evidence and verdict

The gate writes `C17-CLASSIFY.tsv`, the two logs, the official corpus, this report, and `evidence/C17/SHA256SUMS`. The manifest covers every generated artifact and every C17 source/spec/workflow file that determines the result. `--verify` checks those hashes, and CI repeats the generation and byte-diffs the output roots.

The cyclic-trigram bound check: PASS.

**Verdict: C17 complete.**
