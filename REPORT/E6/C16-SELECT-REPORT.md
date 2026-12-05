# C16 SELECT report

## 1. Environment and authority

Environment: C++20; strict -O2 -Wall -Wextra -Werror
Base branch: h2-gates
Head SHA: 8b999cb8132d323f8a20d01dc04115cd28e7e9e2
Authoritative CI run ID: 47507502372
Authoritative CI run URL: https://github.com/nexuss0781/MARP/actions/runs/47507502372
Pull request URL: https://github.com/nexuss0781/MARP/pull/35
C16 status: C16 complete: C16 CI is green and PR #35 is open; no E6-G claim.

C16 implements selection only. It does not claim E6-G, E7, plugins, or C18 run/pipeline behavior.

## 2. Implementation and provenance

Files added for C16 are the selector API/implementation, exact size-only IPC transport and worker, synthetic case generator, gate, standalone unit suite, isolated Makefile/workflow, C16 evidence, and this report. The parent §7.4, E6 component §4.4, and C16 work order were amended together.

The prior PR #32 snapshots were used only as design references for the process boundary and call-chain context. The prototype selector's capped E2 `canonical_key`, missing E2 denotation fields, incomplete spill assumptions, and unresolved wire-byte tie behavior were replaced. The transport is an independently written bounded private IPC format; it is not MARP wire.

## 3. Tree, alternatives, and verification

The selector indexes E4 pre-order nodes by depth and exact interval partition. It accepts same-interval unary edges, treats `level` as absolute, permits a single leaf at level 6 (the bounded 65 MiB stream case), and maps candidates only to exact `(begin,end)` ranges. Every candidate, residual atom, propagated unary alternative, Concat, Repeat, and final root is checked for well-formedness, canonicality, exact length, and streamed equality against the corresponding source interval. A failure aborts; the corrupted-candidate, wrong-length, noncanonical-fragment, invalid-tree, and missing-source rows demonstrate fail-closed behavior.

Source data is read in E2-sized blocks. The large single-leaf test uses a generated zero source and a `Zero` candidate with atom budget zero, so it never materializes the 65 MiB range. Atom fallback itself is represented as independent at-most-1 MiB atoms and is admitted only within the configured atom-chunk cap.

## 4. Effort mapping and exact budgets

E4 `Policy` contributes only the frozen effort value; E5 `budget_for_effort(5)` is used unchanged. At effort 5 its exact fields are `grammar_rules=65536`, `grammar_tokens=16777216`, `transform_trials=1048576`, `generator_trials=262144`, `index_candidates=65536`, and `candidates=1048576. C16 uses `beam_width = 1 + effort` (6 at effort 5) and uses the frozen `candidates` cap for selectable candidates, atom chunks, and child-combination enumeration; the test-only limit override does not affect normative selection.

## 5. Cost estimate

`estimate_bits` is `8 * encoded_size(canon(T)) + Σ atom_bits + Σ model_bits`, all integer arithmetic. SPARSE uses `min(8N, 1 + ceil(N*H0))`; LOW_ENTROPY uses `ceil(N*H0)`; TEXTUAL uses `ceil(N*H1)`; NUMERIC_PLANE uses `ceil(N*H_plane)`; CODE_LIKE uses `ceil(N*H2)`; TOKEN_STREAM uses the order-0 four-byte-token estimate for complete tokens plus eight literal bits per trailing byte; OPAQUE and PERIODIC_RESIDUAL use `8N`. Fixed per-atom model bits follow the normative eight-class table. `H_plane` is the sum of eight independent binary order-0 bit-plane entropies; `H_token` is four-byte order-0 token entropy, normalized to payload bytes, with literal trailing bytes. Both readings use E4 Q24.24 integer floors.

The estimate intentionally counts atom payload twice: E3 `encoded_size` includes raw payload bytes, and Appendix A adds coded `atom_bits` again. This is the parent model; the value is an estimate in bits, never a wire-size claim. Costs are memoized by the exact E6-local interned structural ID; atom payload costs are memoized by `(length,SHA-256)`.

## 6. Exact identity and §7.4 tie-break

The amended tuple is `(kind, argc, canonical child ids, a, b, morph, predictor_id, morph_k, lfsr_conn, lfsr_init, affine_start, affine_step, predictor_param, lexicographic wire bytes)`. Exact post-order keys include kind, all parameters, canonical child identities, and Atom `(length,SHA-256)`. A map interns each exact key and assigns a compact per-selection ID. The numeric ID is used only for equality/memoization; tie ordering compares exact structural identities, not ID allocation order, pointers, Dag indices, or input order. E2 `canonical_key` is not used for beam dedup, cost caching, or tie ordering.

The LFSR KAT has equal-cost, equal-length terms `(Lfsr(conn=1,init=1,n=1))` and `(Lfsr(conn=1,init=257,n=1))`, both denoting byte `0x80`; they resolve at `lfsr_init`, and both candidate orders choose init 1. The final wire-byte component is unreachable for distinct exact canonical terms; a surviving distinct prefix tie is marked `Invalid`/`BLOCKED`, never assigned an arbitrary winner. The 1 MiB regression constructs two distinct Concat identities whose E2 keys both truncate to the same 1,048,576-byte prefix; the gate verifies both identities remain admitted and candidate reversal leaves the selected fingerprint unchanged.

## 7. Classification, errors, and isolation

Final atoms are classified only after root canonicalization through C17 `classify_atom`. C16 verifies structure, lengths, digests, payload order, and denotation are unchanged. A missing `Source` is checked `Io` (the normative E2 `Result` wrapper returns `Invalid`); source-read failures are `Io`, provenance/output mismatches preserve E4 `Mismatch`, candidate failures are `Invalid`, and exhausted resource caps are `Limit`. No exception escapes the normative API wrappers.

`e6_select.o` has no E3 wire symbol; its only size dependency is `e6_detail::size_only`. The C16 gate process serializes the E2 term over a bounded private IPC channel to a separate executable; only that worker includes the E3 header and references `encoded_size`. The C16 component uses no E3 `encode`, `decode`, or `validate`, E7, plugins, C18, clock, locale, environment, randomness, filesystem, filename, or floating point. The worker does not share the conflicting E3/E4 `Source` ABI.

## 8. Evidence and handoff

The gate writes `C16-SELECT.tsv`, `C16-SELECT.log`, `C16-SELECT-tiebreak.log`, the exact synthetic `corpus/E6/select.tsv`, this report, and `evidence/C16/SHA256SUMS`. The manifest hashes every generated artifact and every C16/C17/spec/workflow source that determines the result. `--verify` checks the committed manifest; independent `--out-root` runs are byte-identical. Rows=15, source-null=PASS, large-level=PASS, LFSR tie=PASS, truncation collision=PASS.

C18 owns `run`, threads, scheduling, and spill; E6-G owns integrated wire/large-fixture acceptance. C16 supplies only `select` and `estimate_bits`; it makes no E6-G claim.

**Verdict: C16 complete: C16 CI is green and PR #35 is open; no E6-G claim.**
