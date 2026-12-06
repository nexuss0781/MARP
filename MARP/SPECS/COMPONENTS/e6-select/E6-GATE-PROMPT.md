# E6-G — SELECT Gate — End-to-End Prompt (Local-first, CI-validated)

**Work item:** the integrated **E6-G** gate for **E6 SELECT** (MARP2-E6 v1.0), after the four component work orders **C17 CLASSIFY**, **C16 SELECT**, **C18 PLAN**, and **C19 PLUGIN** are merged green.
**Repository:** `nexuss0781/MARP`. **Base:** the latest **`h2-gates`** head at or after `6796e2b` (PR #37, C19 PLUGIN, merged; C17 `0e1327e`, C16 `6559ce9`, C18 `c9c0922`). Do not branch from `master`.
**Depends on (required):** E0-G, E1-G, E2-G, E3-G, E4-G, E5-G **PASS** with evidence and frozen surfaces; H3 oracle available; **no E7 code linked**; **E6 may call E3 `encoded_size` only**.
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and zlib where the project already permits it. Strict `-Wall -Wextra -Werror`.
**Required outcome:** E6-G is complete only when the **E6-G gate condition (§12.2) is satisfied by a green authoritative GitHub Actions run**, with implementation/harness, gate-written evidence/logs/corpora/manifests/report committed and pushed, **and a pull request is open against `h2-gates`**. E6-G freezes E6.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with the normative text, implement it, record the decision in the report, and keep the gate honest.

> **Phase 5 of 5 — the integrated gate only.** Do not start this work order until **C17 CLASSIFY**, **C16 SELECT**, **C18 PLAN**, and **C19 PLUGIN** are each merged green on `h2-gates` with their own committed evidence. See `MARP/SPECS/COMPONENTS/e6-select/E6-DECOMPOSITION.md`. This work order verifies the merged component surfaces end-to-end; it does not re-implement them and cannot replace their evidence. Only this gate may state **E6-G PASS** and freeze E6.

---

## 0. Read first (normative order)

1. `SPECS/COMPONENTS/e6-select/SPECS.md` — **normative for E6**. All section references below are to this document unless prefixed `parent`.
2. `SPECS/SPECS-V2.md` — parent §6.8 (M7 MDL selector), §6.9 (M9 classifier), §7.1/§7.3 (pipeline), **§7.4 (deterministic tie-breaking)**, §12.3 (fixtures), §13 (resources), **Appendix A (reference cost model)**.
3. `SPECS/COMPONENTS/e4-measure/SPECS.md` and `SPECS/COMPONENTS/e5-structure/SPECS.md` — frozen APIs and the exactness/determinism rules E6 consumes.
4. `REPORT/E4/E4-GATE-REPORT.md`, `REPORT/E5/E5-GATE-REPORT.md` — what is already frozen and how the evidence is produced.

The prompt is a work order; the spec wins on conflict. Record every non-obvious reading in the report.

---

## 1. Mission — the gate condition (§12.2)

> **For every fixture in the gate set, `decode(encode(discover(x))) = x` byte-exactly and by SHA-256; two encodes and one-versus-four-thread encodes are byte-identical; F10 satisfies `wire/input <= 1.005`; F02/F03 wire `<= 1 MiB` and F04 wire `<= 8 MiB`; structural coverage on F02–F08 is at least 99.9 %; a deliberately corrupted candidate aborts selection; and every atom class is exercised. One failure fails the gate.**

There is no tolerance, no retry, and no partial pass.

---

## 2. Execution model

- **Component inputs are frozen:** start from the `h2-gates` head where C17, C16, C18, and C19 are merged green. Re-verify their evidence manifests; do not edit their sources or evidence except a minimal, justified, compatible fix kept green and documented.
- **Local-first:** iterate locally on build, selection, determinism, coverage, classification, and tie-break.
- **CI-authoritative:** the committed evidence must match a green GitHub Actions run on the pushed head. A local PASS with no green run is not E6-G PASS.
- **Bounded runtime:** the gate must run in bounded time and memory on the CI host. Use virtual/sparse sources and streaming encode/decode for the 1 GiB and 4 GiB fixtures; never materialise a multi-GiB input in RAM. Give the gate workflow a generous timeout and record per-fixture wall time and peak RSS as **report rows only**.
- **Host limits are honest:** if the host cannot materialise or complete a fixture within the declared limits, record that fixture/row **BLOCKED**, never PASS. A `BLOCKED` row means E6-G is not PASS.
- **No partial pass:** one failed row, missing log, missing fixture, hand-edited TSV, or non-zero stage exit fails the gate (§12.6).

---

## 3. Component scope and public surface

E6 has four responsibilities (§3):

| id | role | deliverable |
|---|---|---|
| C16 | `SELECT` | `select`, `estimate_bits`, tie-break |
| C17 | `CLASSIFY` | `classify_atom`, class thresholds |
| C18 | `PLAN` | `run`, streaming and parallel merge |
| C19 | `PLUGIN` | optional proposal interface |

Each responsibility is closed by its own component work order and merged PR; E6-G verifies them end-to-end. The component work orders are `C17-CLASSIFY-PROMPT.md`, `C16-SELECT-PROMPT.md`, `C18-PLAN-PROMPT.md`, and `C19-PLUGIN-PROMPT.md`.

The public API is §8, as merged: C17, C16, C18, and C19 already own these declarations. E6-G consumes them; it does not redeclare or reimplement them.

```cpp
namespace marp::v2 {

struct SelectionInput {
    const CandidateSet& candidates;
    const std::vector<Segment>& tree;
    const Provenance& provenance;
    const Policy& policy;
    const Source* source = nullptr;   // additive C16 field; null fails closed
};

Result<Ir>        select(const SelectionInput&);
MeasureResult<Ir> select_checked(const SelectionInput&);
BigInt            estimate_bits(const Ir&);
MeasureResult<BigInt> estimate_bits_checked(const Ir&);
u8                classify_atom(std::span<const u8>);

struct RunOptions {                    // additive C18 options
    u32 threads = 1;
    u64 memory_cap = 64ull << 20;
};
MeasureResult<Ir> run(Source&, const Policy&);
MeasureResult<Ir> run(Source&, const Policy&, const RunOptions&);
// Instrumented overloads add PlanStats / FrontierAlignment for the gate.

struct Plugin {                        // C19; interface only, no implementation
    virtual ~Plugin() = default;
    virtual std::string_view id() const = 0;
    virtual Result<std::vector<Candidate>> propose(Source&, const Segment&) = 0;
};

} // namespace marp::v2
```

The normative `run(Source&, const Policy&)` is already exactly `run(source, policy, RunOptions{})`; 1-vs-4-thread determinism is proven through the `RunOptions` overload. Record the inherited surface in the report; do not add a second options type.

Suggested layout, mirroring E4/E5: `include/mapr/e6/*.hpp`, `engine/src/e6/*.cpp`, `engine/src/e6g/*` (gate harness only), `engine/tests/e6/*`, `engine/Makefile.e6`, `.github/workflows/e6-gate.yml`.

---

## 4. Preconditions (§12.1)

Record each in the report and in the gate log:

- E0-G … E5-G PASS with committed evidence; E1/E2/E3-G/E4-G/E5-G surfaces frozen.
- Fixtures F00–F10 and F15 generated deterministically and hashed.
- **F11 and F12 supplied with recorded paths and SHA-256** for the real-bytes rows (see §5.2).
- No plugin linked into the gate or loaded by the default path.
- Host able to materialise/stream the declared fixture sizes, or the affected rows are BLOCKED.

If a precondition is unmet, the gate is **BLOCKED**, never PASS.

---

## 5. Fixtures and corpus (§12.3)

### 5.1 Generated fixtures

Generate deterministically from fixed seeds and pinned constants; record `id`, exact length, and SHA-256 in `specs_and_reports/v2/corpus/E6/corpus.tsv`. No clock, environment, address, or random device may influence a fixture.

| id | fixture | size |
|---|---|---|
| `F00` | empty | 0 |
| `F01` | one byte `0xA5` | 1 |
| `F02` | zeros | 1 GiB |
| `F03` | repeated 64 KiB text | 1 GiB |
| `F04` | 64 KiB tile repeated | 4 GiB |
| `F05` | affine gradient | 256 MiB |
| `F06` | affine counter | 1 GiB |
| `F07` | LFSR | 1 GiB |
| `F08` | nested 4 KiB base → 1 MiB unit, 1 mutation/MiB | 1 GiB |
| `F09` | 10 × 100 KiB near-duplicates, 1 % mutation | 1 MiB |
| `F10` | seeded random | 1 GiB |
| `F11` | supplied real bytes | any |
| `F12` | supplied entropy-coded bytes | any |
| `F15` | mixed 4 GiB | 4 GiB |

F13/F14 virtual probes are E7-G, not E6-G.

For F02–F08, F10, F15, implement a deterministic **random-access `Source`** that generates the fixture bytes at the requested offset (tile, counter, LFSR, affine, nested, splitmix64 random, mixed concatenation). Provenance and the gate hash the stream without materialising it. F00/F01/F09 may be materialised. A sparse file is acceptable only if it is deterministic and its SHA-256 is recorded.

### 5.2 F11/F12 — the real-bytes rows

The current H1 registry marks F11/F12 **BLOCKED** because no external paths are registered. E6-G cannot PASS while they are missing. This prompt adopts the narrow, honest reading:

- **F11** — an existing committed, opaque binary artifact: `specs_and_reports/v2/W-V1/test_1mb.mapr` (1,038,503 bytes). Pass it via `--real`.
- **F12** — a committed, deterministic already-entropy-coded byte string: `specs_and_reports/v2/corpus/E6/real/F12.zlib`. **It is not committed yet**; E6-G creates it deterministically (for example `gzip -9 -n` over a pinned E6 corpus payload, or an equivalent fixed zlib level-9 stream), commits the bytes, and records in `corpus/E6/corpus.tsv` the exact generator command, the input payload's SHA-256, the output length, and the output SHA-256. Pass it via `--coded`. The stream must be reproducible byte-for-byte; do not ship a host-dependent compressor version without recording the exact command and verifying the pinned SHA-256.

Rules:

- The gate reads bytes only. It MUST NOT inspect a file name, extension, or media type.
- Record the exact path and SHA-256 of F11/F12 in `corpus/E6/corpus.tsv` and the report.
- If the operator supplies external paths (`--real`, `--coded`), prefer them and record the supplied paths.
- The report must state exactly what F11/F12 are. Do **not** claim PDF/video/zip coverage unless such files were actually supplied; a committed `.mapr` binary and a zlib stream are the honest, limited real-bytes pair.
- If neither the committed pair nor external paths are available, mark the F11/F12 rows **BLOCKED** and the gate **BLOCKED**; never PASS.

---

## 6. C16 SELECT — exact requirements (§4.1–§4.5, §5.1–§5.2)

C16 is merged and frozen. E6-G re-verifies the behavior below on the integrated fixtures and re-verifies C16's evidence manifest; it does not reimplement the selector or replace C16's evidence.

### 6.1 Tree indexing

- The E4 tree is pre-order from the coarsest active scale; every node is `[begin, end)` with `depth` and absolute `level`.
- **Leaves may be at `base(L) > 0`** for large inputs (E4 §4.6.1: 65 MiB → level 6, 1 GiB → 7, 4 GiB → 8). Treat `Segment::level` as the absolute scale index; **never assume leaves are level 0**.
- Derive children from the pre-order intervals and depths (or an equivalent exact index). A single-leaf tree at level `> 0` is valid. Handle `L = 0` (one zero-length leaf `[0,0)`) as the `Empty` term, not as an empty atom.

### 6.2 Selectable candidates

A candidate is selectable at a node iff `candidate.where` equals that node's interval **exactly**. Candidates that do not align with a node are not selectable. E5 emits verified candidates; E6 re-verifies every alternative it admits.

### 6.3 Alternatives (§4.2)

For each node, bottom-up, build up to `beam_width` alternatives:

1. **Candidate:** `canon(c.fragment)` for every selectable verified candidate `c`.
2. **Atom:** `Atom(residual)` for the node's bytes. If the node is larger than `kAtomMax` (1 MiB), canonicalise as a `Concat` of 1 MiB atoms. This alternative is always available, subject to the atom budget.
3. **Concat:** `canon(Concat(best_1, …, best_k))` over the node's children, where each `best_i` ranges over that child's beam.
4. **Repeat:** if all children alternatives are structurally identical and the node length is an exact multiple, `canon(Repeat(child, k, 0))`.

Duplicate exact canonical identities are collapsed before ranking. The Atom alternative guarantees at least one alternative whenever the atom budget suffices.

### 6.4 Exact re-verification (§5.1)

Every alternative is re-verified against the node's source range before it can be ranked:

```
check_well_formed(t) ∧ check_canonical(t)
∧ ℓ(t) = node length
∧ eval_stream(t) = source[node]
```

A failure returns `Invalid` and aborts selection; it is **never** silently dropped or ranked lower. Use E2 `check_well_formed` / `check_canonical` and `PreparedEval::eval_stream` (or `eval_range`) with a comparing sink; stream large ranges, do not materialise 4 GiB.

### 6.5 Cost (§4.3, parent §6.8, Appendix A)

```
cost_bits(T) = 8 * encoded_size(canon(T))
             + Σ_{atom ∈ atoms(T)} atom_bits(atom)
             + Σ_{atom ∈ atoms(T)} model_bits(class(atom))
```

- `encoded_size` is **E3's exact canonical wire size** — the only E3 function E6 may call.
- `atom_bits` follows parent Appendix A with a provisional class per atom. A provisional class never changes boundaries or denotation.
- `model_bits` table is fixed:

| class | `model_bits` |
|---|---|
| `OPAQUE` | 128 |
| `SPARSE` | 64 |
| `LOW_ENTROPY` | 64 |
| `PERIODIC_RESIDUAL` | 64 |
| `TEXTUAL` | 128 |
| `NUMERIC_PLANE` | 64 |
| `CODE_LIKE` | 64 |
| `TOKEN_STREAM` | 64 |

- `encoded_size` already includes the raw atom payload bytes; parent §6.8 adds `atom_bits` on top. **Implement the double count, record it in the report, and never report the estimate as a size.**
- The cost is an integer number of bits. Memoise by the exact interned canonical identity (C16's E6-local structural id); shared subtrees are costed once. Do **not** use E2 `canonical_key` for identity: it truncates descriptors at 1 MiB and is not injective for large terms (C16 errata).
- The provisional class may be `classify_atom` (recommended: one source of truth) or a documented cheaper deterministic mapping. The final class is always §4.7, assigned after canonicalisation.

### 6.6 Ranking and beam (§4.4, amended parent §7.4)

Sort alternatives by `(cost_bits, tie_key)`. `tie_key` is the **merged C16 amended tuple** (approved errata; the parent's original seven fields omit E2 denotation-affecting parameters):

```
(kind, argc, canonical child ids, a, b, morph, predictor_id,
 morph_k, lfsr_conn, lfsr_init, affine_start, affine_step,
 predictor_param, lexicographic wire bytes)
```

`kind` by numeric value; `argc` exact; child ids by their exact interned canonical order; `a`, `b` as exact integers; every remaining parameter exact. Irrelevant fields for a kind are zero. `canonical child ids` are C16's exact content-addressed identities, not Dag indices, pointers, insertion order, or E2 `canonical_key`. No pointer values, timestamps, or hash-map iteration order may influence the choice. Keep the first `beam_width` distinct exact canonical identities.

The final `lexicographic wire bytes` component remains as a last resort but is unreachable for distinct canonical terms when the identity is exact: two alternatives that agree on every preceding field have the same canonical identity and are collapsed as duplicates. Do **not** call E3 `encode` to obtain wire bytes. The observed LFSR pair must resolve at `lfsr_init` (`1 < 257`). Record the errata in the E6-G report and re-verify C16's tie-break evidence; if a genuinely distinct pair ties through every field, the gate is `BLOCKED` with the exact pair, never a fabricated winner.

The root's best alternative is the selected term. The selector is **not** a global minimiser and is never reported as one.

### 6.7 Assembly (§5.2)

1. `canon(root)`.
2. Re-verify denotation against the source.
3. Assign final `klass` to every atom via §4.7.
4. Re-run `check_canonical`; classification MUST NOT alter ids, lengths, payloads, or order.
5. Return the `Ir`.

Atom sharing follows E2's `Dag` rules. The selector's cost does not model sharing exactly; the final wire size is measured by E7/E0.

---

## 7. C17 CLASSIFY — exact requirements (§4.7, §4.8)

C17 is merged and frozen. E6-G re-verifies the KAT, determinism, purity, and final-position rule through the merged `classify_atom`; it does not reimplement the decision list.

`classify_atom(payload)` is a pure decision list over exact integer statistics. All thresholds are Q24.24 or exact counts. No floating point, no locale.

Definitions on payload `x` of length `N > 0`:

- `H0`, `H1`, `H2`: E4's integer entropies; H2 sampled above 2 MiB.
- `zero = #{i : x[i]=0} / N` in Q24.24.
- `printable = #{i : x[i] ∈ [0x20,0x7E] ∪ {09,0A,0D}} / N`.
- `diversity = |{4-byte tokens}| / min(N, 4096)` in Q24.24.
- `skew = max_j |2·ones_j − N| / N` over the 8 bit planes.
- `stride_gain = H0 − H1_stride` in Q24.24, where `H1_stride` is the aggregate entropy of positions modulo the best `s ∈ {2,3,4,8,16,32,64,256,4096}`.
- `repeat16 =` fraction of positions whose 16-byte window occurred earlier in `x`, in Q24.24.
- `period`: smallest `p < N` with full verification, else `N`.

Decision list, first match wins (exact integer comparisons; no decimal literal evaluated at runtime):

| order | class | condition |
|---|---|---|
| 1 | `SPARSE` | `zero_q24 >= 2^23` |
| 2 | `OPAQUE` | `H1_q24 · 10 >= 79 · 2^24` |
| 3 | `TEXTUAL` | `printable_q24 · 10 >= 9 · 2^24` and `diversity_q24 >= 2^23` |
| 4 | `NUMERIC_PLANE` | `skew_q24 >= 2^23` and (`H0_q24 <= 4 · 2^24` or `stride_gain_q24 >= 2^23`) |
| 5 | `LOW_ENTROPY` | `H0_q24 <= 4 · 2^24` |
| 6 | `CODE_LIKE` | `H2_q24 <= 6 · 2^24` and `repeat16_q24 · 20 >= 2^24` |
| 7 | `PERIODIC_RESIDUAL` | `repeat16_q24 >= 2^22` and `period = N` |
| 8 | `TOKEN_STREAM` | `H1_q24 · 2 <= 13 · 2^24` and `repeat16_q24 · 10 >= 2^24` |
| 9 | `OPAQUE` | fallback |

Class numbering is exactly parent §6.9: `OPAQUE=0`, `SPARSE=1`, `LOW_ENTROPY=2`, `PERIODIC_RESIDUAL=3`, `TEXTUAL=4`, `NUMERIC_PLANE=5`, `CODE_LIKE=6`, `TOKEN_STREAM=7`. An empty atom is invalid at E3; classification is total on non-empty payloads.

Classification runs **after** final canonicalisation, on final atom payloads. It is advisory to NEZITOR and never changes denotation or atom boundaries. Classification is a pure function of payload bytes; a second run must produce identical labels.

**KAT (§12.3, amended):** `C-KAT` has eight official payloads pinned by exact length and SHA-256 in `corpus/E6/classify.tsv`. Six KAT payloads are exactly 4 KiB. `PERIODIC_RESIDUAL` and `TOKEN_STREAM` use the smallest deterministic witness established for the intended class, capped at `kAtomMax` (1 MiB), because the 4 KiB order-2 entropy bound makes those two labels unreachable at 4 KiB. The gate records the exact length, SHA-256, intended label, actual label, and verdict for each of the eight official payloads. The 4 KiB attempts are retained separately as `BLOCKED` defect evidence and are never relabeled. Thresholds, precedence, class numbering, and the decision list are unchanged. The established witnesses are `extended-3` (1,011,472 bytes) and `extended-7` (781,472 bytes); both are below `kAtomMax`. An intended/actual disagreement is a specification defect to resolve before the gate run, never by changing the verdict. Require all eight classes present across the official set.

---

## 8. C18 PLAN — pipeline, streaming, determinism (§5.3, §5.5, §11)

`run(source, policy)` executes in this order:

1. provenance (E4);
2. segmentation (E4), with the requested thread count;
3. probes (E4, parallel by segment — use `probe_all` with the leaf partition, or a documented bounded reading);
4. discovery (E5, parallel by segment, frozen index snapshot, serial merge);
5. selection (E6, serial bottom-up);
6. canonicalisation (E2);
7. classification (E6);
8. return the `Ir`.

E7 adds encoding, self-verification, and atomic write. E6 does **not** write a final file, parse a command line, or translate to MAU.

- Merge order is segment begin, then candidate key. Completion order is discarded.
- The output is identical at 1 and 4 threads and across repeated runs (E6-I5).
- Selection order is post-order over the tree; candidate and beam order are total and independent of discovery order.
- Parallel discovery uses a frozen index snapshot; insertion happens in the serial merge.
- No wall-clock limit participates in a decision.
- Memory is bounded by the policy: beam width, candidate caps, atom budget, spill cap. Atom payloads may spill to **unnamed temporary handles**, deleted on exit; spill failure is `Io`, never a partial term. A named output file is forbidden.
- Discovery regions: pass the E4 leaf partition when the leaf count is bounded and useful. For a small input whose base-level leaf count would make discovery meaningless (e.g., 64 B leaves), you may pass a coarser E4 tree frontier (such as the 1 MiB scale) instead, provided every candidate still aligns exactly with a tree node. Record the chosen frontier level and the reason in the report; the gate checks alignment on every candidate.

---

## 9. C19 PLUGIN — optional interface (§5.4)

C19 is merged and frozen: it provides the abstract `Plugin` interface and no implementation, registry, factory, loader, or gate path. E6-G re-verifies that absence; it does not add a plugin path.

Plugins are **disabled by default and in every gate run**. A plugin proposal would enter the same verification predicate and the same selector; it cannot change the wire format, introduce file-type semantics, bypass verification, be required by any gate, or alter `klass` after classification.

The gate binary MUST NOT load a plugin. Do not implement, register, `dlopen`, or link a plugin implementation into `e6g_gate`. The interface header may exist in the library; the gate must not instantiate it. The isolation check verifies this.

---

## 10. E6-G procedure (§12.4)

1. Build the engine and harness with `-O2 -Wall -Wextra -Werror` (strict C++20).
2. Generate `F00–F10`, `F15`; record SHA-256 in `corpus/E6/corpus.tsv`. Register F11/F12 per §5.2 or mark rows BLOCKED.
3. For every fixture, run `run` + `encode` at effort 5, `threads = 1`, twice, and `threads = 4`, twice.
4. For each of the four wires:
   - decode with E3 and with H3; compare bytes to the input and compare SHA-256;
   - record input bytes, wire bytes, ratio, encode/decode exit codes, and RSS.
5. Require all four wires to be byte-identical for each fixture.
6. F10: require `wire · 1000 <= input · 1005`; record atom residual and structurally uncovered bytes.
7. F02/F03: require `wire <= 1 048 576`; F04: require `wire <= 8 388 608`.
8. Coverage: compute §4.5 on the canonical decoded `Ir` for F02–F08. Require `covered · 1000 >= 999 · L` for each. Record `covered`, `L`, `coverage_q24`, `stored_atom_bytes`, `uncovered_output_bytes`.
9. Corrupted-candidate injection: construct a `CandidateSet` with one fragment whose denotation differs from its declared range; call `select`; require `Invalid` and no root term.
10. Tie-break: construct equal-cost alternatives in both input orders; require the amended §7.4 winner (exact interned identities, extended parameter tuple). Repeat with permuted child order where semantics allow. The LFSR pair must resolve at `lfsr_init`; the wire-byte component must not be requested from E3.
11. Classification: run `classify_atom` on the eight KAT payloads and on every final atom; require deterministic labels, all eight classes present across the KAT set, and no label change on a second run.
12. Plugin check: verify the gate binary has no plugin loaded and that the default `run` path uses none.
13. Record memory and throughput as report rows. They do not decide the gate.
14. Write one row per fixture and check; PASS only if every row is `PASS`.

### Large-fixture execution

- F02–F08, F10, F15 are 256 MiB–4 GiB. Use a deterministic virtual `Source` and stream provenance/segmentation/discovery/encode/decode.
- Do not require 4 GiB RSS. The declared design bound (parent §13: encode 4 GiB `<= 256 MiB` RSS, decode `<= 128 MiB`) is a **report row**, not a binary gate (amendment A2/A7).
- Store at most one reference wire per fixture and compare the other three streaming, or compare wire SHA-256 and decode each wire; delete temp files between fixtures. Never leave four 1–4 GiB wire files on the runner.
- H3 verification may use `oracle::verify_file` on a temp wire; if H3 cannot handle a fixture within its limits, record BLOCKED, never PASS.
- Record per-fixture wall time and peak RSS. If the CI host cannot complete a fixture within the declared bound, mark that row BLOCKED and the gate BLOCKED.

---

## 11. Evidence (§12.5)

Write these files from the gate process, never by hand:

```text
specs_and_reports/v2/gates/E6-G.tsv
specs_and_reports/v2/logs/E6-G.log
specs_and_reports/v2/logs/E6-G-determinism.log
specs_and_reports/v2/logs/E6-G-tiebreak.log
specs_and_reports/v2/logs/E6-G-classify.log
specs_and_reports/v2/corpus/E6/corpus.tsv
specs_and_reports/v2/corpus/E6/coverage.tsv
specs_and_reports/v2/corpus/E6/classify.tsv
specs_and_reports/v2/evidence/E6/SHA256SUMS
REPORT/E6/E6-GATE-REPORT.md
```

`E6-G.tsv` columns (12):

```
fixture  input_bytes  wire_bytes  ratio  sha_match  covered_bytes  coverage_q24  atom_bytes  threads  run  verdict  log
```

`corpus/E6/corpus.tsv`: `id`, exact length, SHA-256, construction/registration note.
`coverage.tsv`: interval-union count, stored atom bytes, uncovered output bytes per fixture.
`classify.tsv`: KAT payload id, length, SHA-256, intended class, actual class, verdict; final atom labels per fixture in the classify log.
`corpus/E6/classify.tsv`, `corpus/E6/select.tsv`, and `corpus/E6/plan.tsv` are inherited component evidence. E6-G re-verifies them and must not rewrite them; it writes `corpus.tsv`, `coverage.tsv`, and its own logs. `SHA256SUMS` hashes every evidence/log/corpus/report file the gate writes and the E6 source files that determine the result.

The gate must support `--verify` (re-hash committed evidence) and a repeat run to a temporary root; CI regenerates and diffs every artifact. No hand-edited values.

---

## 12. Fail conditions (§12.6)

The gate fails on any of:

- one fixture that does not round-trip byte-exactly;
- one SHA-256 mismatch;
- one non-identical wire across the four runs;
- F10 ratio above 1.005;
- F02/F03 above 1 MiB, or F04 above 8 MiB;
- F02–F08 coverage below 99.9 %;
- a corrupted candidate admitted, or selection not aborting;
- a tie-break decision that disagrees with the amended §7.4 tuple, or one that had to fall through to the wire-byte component for distinct canonical terms;
- a non-deterministic or impure classification;
- any plugin active in the gate run;
- a missing fixture, missing log, or hand-edited TSV value;
- a non-zero exit from any stage.

No tolerance, no retry, no partial pass.

---

## 13. Isolation and authority boundary (§10, E6-I1–I12)

**E6 may:**

- call E2 for canonicalisation, lengths, evaluation, and `Dag`;
- call **E3 `encoded_size` only**;
- call E4 and E5;
- choose the root term and assign atom classes;
- run optional plugins through the same verifier;
- return an `Ir`.

**E6 may not:**

- encode, decode, or validate wire in the E6 component;
- write a final file or parse a command line;
- translate to MAU or certify;
- admit an unverified candidate;
- let a plugin change the format or bypass verification;
- branch on file names, extensions, or media types.

Precise checks:

- The **E6 component** (`engine/src/e6/*.cpp`) must not call E3 `encode`, `decode`, or `validate`. Compile the E6 component objects separately and run `nm -u` (or `nm -C --undefined-only`); the only allowed E3 undefined symbol is `encoded_size`. The **gate harness** (`engine/src/e6g/*`) may call E3 `encode`/`decode`/`validate`; it is not the E6 component.
- No E7 source or symbol anywhere in the E6 build or gate binary.
- No plugin implementation, registration, or `dlopen` in the gate.
- No file-name/extension/media-type branching in E6 or the gate fixture selection.
- E6 does not link E7. The gate links E1/E2/E3/E4/E5/E6 + H3 only.
- Do not break H1–H4, E1–E5, C03–C15, E2-G/E3-G/E4-G/E5-G implementations/evidence/workflows except minimal, justified, compatible fixes kept green in CI and documented.
- Isolated `engine/Makefile.e6` and `.github/workflows/e6-gate.yml`; strict flags; no build artifacts committed.

---

## 14. Deliverables

The C16–C19 sources and their evidence already exist from the merged component PRs and must be preserved. This work order adds the integrated harness and gate artifacts:

```text
include/mapr/e6/*.hpp                         (C16-C19 public surface; inherited, preserved)
engine/src/e6/*.cpp                           (select, classify, plan, plugin; inherited, preserved)
engine/src/e6g/*                              (integrated gate harness, corpus, evidence, verify)
engine/tests/e6/*                             (inherited component tests plus integrated tests)
engine/Makefile.e6                            (integrated build, sanitizer, isolation target)
.github/workflows/e6-gate.yml                 (build, gate, verify, repeat diff, sanitizer, isolation)
specs_and_reports/v2/gates/E6-G.tsv
specs_and_reports/v2/logs/E6-G.log
specs_and_reports/v2/logs/E6-G-determinism.log
specs_and_reports/v2/logs/E6-G-tiebreak.log
specs_and_reports/v2/logs/E6-G-classify.log
specs_and_reports/v2/corpus/E6/corpus.tsv
specs_and_reports/v2/corpus/E6/coverage.tsv
specs_and_reports/v2/corpus/E6/classify.tsv
specs_and_reports/v2/evidence/E6/SHA256SUMS
REPORT/E6/E6-GATE-REPORT.md
```

---

## 15. Report (`REPORT/E6/E6-GATE-REPORT.md`)

Include:

1. Environment, base branch, head SHA, authoritative CI run ID(s) and URL(s).
2. Preconditions and component state: C17/C16/C18/C19 merged green with their PR URLs and CI runs; E0–E5 and H3 PASS; no E7; E6-only `encoded_size` check; inherited component evidence manifests verified.
3. Files changed/added; boundary confirmations; no regressions.
4. Fixture identities and counts; F11/F12 provenance and exact SHA-256; what they are and are not.
5. Results: exact round-trip for every fixture; four-wire identity; F10 ratio; F02/F03/F04 size bounds; coverage with exact numerators; corrupted-candidate abort; tie-break winner; classification KAT/all classes/purity; plugin absence; RSS/throughput report rows.
6. Spec readings/decisions/limitations: tree indexing with `base(L) > 0`, discovery frontier, provisional class, cost double count, atom spill, large-fixture streaming, any BLOCKED row.
7. Evidence summary/manifest.
8. Clear **E6-G PASS** (all rows PASS) or **BLOCKED/FAIL** with reasons. Never claim PASS with a BLOCKED row.

---

## 16. Acceptance checklist (CI-authoritative)

- [ ] Preconditions satisfied/recorded; no E7 linked; E6 component calls E3 `encoded_size` only.
- [ ] C17/C16/C18/C19 merged evidence manifests re-verified unchanged; no component source or evidence edited.
- [ ] Builds warning-free; tests pass; no regressions.
- [ ] Fixtures F00–F10/F15 generated deterministically with recorded SHA-256; F11/F12 registered with paths/SHA-256 (or rows BLOCKED).
- [ ] Every fixture round-trips byte-exactly and by SHA-256 with E3 and H3.
- [ ] Four wires per fixture byte-identical (two runs × 1 and 4 threads).
- [ ] F10 `wire · 1000 <= input · 1005`.
- [ ] F02/F03 `<= 1 MiB`; F04 `<= 8 MiB`.
- [ ] F02–F08 coverage `covered · 1000 >= 999 · L`; exact numerators recorded.
- [ ] Corrupted candidate aborts with `Invalid` and no root.
- [ ] Tie-break matches the amended §7.4 tuple in both input orders; the LFSR pair resolves at `lfsr_init`; no wire-byte fallback for distinct canonical terms.
- [ ] Classification pure, deterministic, all eight classes exercised; final atoms classified after canonicalisation.
- [ ] No plugin linked/loaded/required; default path uses none.
- [ ] No file-name/extension/media-type branching.
- [ ] Evidence/logs/corpora/manifests/report committed and matching the final green CI run.
- [ ] `REPORT/E6/E6-GATE-REPORT.md` states **E6-G PASS** (or BLOCKED/FAIL honestly).
- [ ] Pull request opened against `h2-gates`; URL recorded in the report.

---

## 17. Open the pull request (mandatory)

Finishing the gate and evidence is not completion. After the final green CI run, with every evidence/log/corpus/manifest/report file committed and pushed to your working branch:

```bash
gh auth switch --user nexuss0781
git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "E6-G: integrated SELECT gate PASS" \
  --body-file REPORT/E6/E6-GATE-REPORT.md
```

Rules:

- Base is **`h2-gates`**, never `master`.
- The PR body must link the authoritative green CI run ID(s) and URL(s) and state that the committed gate TSV/logs/corpora/manifests/report match that run.
- If a PR for this branch already exists, update it (push + edit the body) instead of opening a duplicate.
- **Do not self-merge.** Leave the PR open for review; merging is a separate decision.
- Record the PR URL in `REPORT/E6/E6-GATE-REPORT.md` and in your final message.

**E6-G is complete only when the gate condition is satisfied by green CI with committed evidence, and the pull request against `h2-gates` is open. This freezes E6.**

---

## 18. Implementation notes and pitfalls

- **Tree children:** the E4 tree is pre-order. A stack over `(begin, end, depth)` gives exact children; a single-leaf tree at level `base(L) > 0` is valid. Do not assume level 0.
- **Empty input:** F00 is the `Empty` term, not an empty atom. Round-trip must succeed.
- **Atom split:** `kAtomMax = 1 MiB`. A node larger than that becomes a `Concat` of 1 MiB atoms; `canon` may further fold.
- **Repeat:** only when all children are structurally identical and the length is an exact multiple; `Repeat(child, k, 0)` must pass `canon` and re-verification.
- **Cost double count:** `encoded_size` includes payload bytes; `atom_bits` adds them again per parent §6.8. Record the double count; never call the estimate a size.
- **Provisional class:** using `classify_atom` is simplest and keeps one decision list; memoise by atom digest.
- **Tie-break:** compare the extended amended tuple in order. Child ids are the exact interned canonical identities; the final wire-byte component is unreachable for distinct canonical terms and must not be produced by E3 `encode`. The LFSR pair resolves at `lfsr_init`.
- **Corrupted candidate:** mutate a fragment's payload or declared range so its denotation differs; `select` must return `Invalid` and no root. A silently dropped candidate fails the gate.
- **Classification:** all statistics are integer Q24.24; `2^24` is the unit; no floating point anywhere. H2 is sampled above 2 MiB per E4.
- **Coverage:** interval union over reachable non-Atom/non-Empty/non-plain-Concat nodes; `Repeat(Atom(tile), q, 0)` is fully covered; `Concat(Atom, Atom)` is not. `L = 0` is full coverage.
- **Determinism:** no clock, locale, address, thread count, hash-map iteration, or file name may influence a value. Sort every comparison.
- **Large fixtures:** virtual sources, streaming sinks, one reference wire, delete temp files. Do not let the 4 GiB fixture turn into 4 GiB RSS or four 4 GiB files.
- **CI flakes:** C10/C13 `pipefail`/SIGPIPE and E2-G's 45-minute timeout are pre-existing. Do not mask an E6 failure with them; if one flakes, rely on the duplicate push/PR run on the same SHA that passes and say so.

**Done when:** E6-G PASS with green authoritative CI, committed gate-generated evidence, no E7 link, E6-only `encoded_size`, and an open PR against `h2-gates`.
