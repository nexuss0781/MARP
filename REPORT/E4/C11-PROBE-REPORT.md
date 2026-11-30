# C11 PROBE — blocked: change-point locality conflict

**Status: BLOCKED.** C11 is not implemented or accepted; E4-G is not claimed.
This is a specification conflict, not a green CI result. No evidence TSV, log,
manifest, C11 workflow, or acceptance claim has been fabricated.

## Environment and base

- Branch: `arena/ddb3f42e-marp`; base `b19483005613f36a2e95f8330daf4ed4201e0aba`, verified as the remote `h2-gates` head.
- Local witness: GCC 12, C++20, strict warnings, against the existing E1, C09 and C10 sources. No E2–E7 linkage.
- CI run ID/URL: none for this branch; the witness is a local result, not CI validation.

## Conflict

MARP2-E4 §4.8 defines `ChangePoint` as **a boundary inserted by §4.5**;
§4.5 determines it using 4096 bytes on *both* sides, the global hop grid,
cap and deduplication. But §4.7, §5.3 and invariant E4-I7 require the
observation's `where` to lie inside the probed segment, and E4-I2 and the
request require that it depend only on bytes in that `where` and recorded
parameters. The API `probe(Source&, const Segment&, const Policy&)` receives
no change-point provenance. In particular a short segment beginning at a
change-point cannot contain the preceding 4096 bytes. Looking outside the
segment violates locality; recomputing §4.5 on just the segment changes the
grid, cap and dedup and does not establish that its boundary was inserted by
C10. Calling `change_points` on the whole source would likewise violate
locality. Neither alternative is the requested semantics.

## Executable witness

`engine/tests/e4/c11_change_point_blocker.cpp` constructs two sources of 8192
bytes. A is 4096 mostly zero bytes (every sixth byte is `1`) followed by 4096 `0xff` bytes; B is 8192 `0xff`
bytes. Both have identical bytes in the valid segment `[4096,4097)`, with the
same segment metadata and policy. Their C10 change-point sets differ at that
segment's begin. Thus a local probe given the same segment and parameters
cannot determine whether that boundary is a §4.5 change point in both sources.
The difference is outside `where`; it is not an ambiguity that a local
implementation can resolve by choosing a polynomial encoding or default.

Run from the repository root:

```sh
g++ -std=c++20 -pedantic -Wall -Wextra -Werror -O2 -pthread -Iinclude \
  engine/tests/e4/c11_change_point_blocker.cpp engine/src/e1_bigint.cpp \
  engine/src/e1_sha256.cpp engine/src/e1_gear.cpp \
  engine/src/e4/e4_provenance.cpp engine/src/e4/e4_segment.cpp \
  -o /tmp/c11_change_point_blocker
/tmp/c11_change_point_blocker
```

Observed locally, exit code 0:

```text
A points: 1:4096
B points: 0:
A gear contains 4096: 0
[4096,4097) equal: 1
```

This witness uses the actual C10 `change_points` routine, not a hypothetical
implementation. `[4096,4097)` is a valid input segment for the specified probe
API; the conflict also affects leaf-oriented use when a leaf is too short to
contain both evidence windows.

## Files and handoff

Only this report and the standalone witness were added. No C11 probe kinds,
sampling, period verification, merge, test suite or harness evidence are
claimed implemented. Before C11 acceptance, the spec owner must choose and
specify a consistent authority boundary: for example, make change points
segmentation metadata with an explicitly recorded evidence range and
reproducible provenance/parameters (and reconcile the requirement that
`where` lie inside the segment), or redefine ChangePoint as a local statistic
rather than an assertion that C10 inserted a boundary. Such a decision must
also specify the global grid, cap and dedup evidence needed to reproduce an
inserted-boundary claim. Once resolved, implement all probes and validate the
complete checklist locally and in CI; integrated E4-G remains separate.
