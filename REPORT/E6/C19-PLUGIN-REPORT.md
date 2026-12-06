# C19 PLUGIN report

Environment: C++20; strict -O2 -Wall -Wextra -Werror; ubuntu-latest; g++ (GCC) on the GitHub Actions image
Base branch: h2-gates
Head SHA: 94f84b5
Authoritative CI run ID: 47642411976
Authoritative CI run URL: https://github.com/nexuss0781/MARP/actions/runs/47642411976
Pull request URL: https://github.com/nexuss0781/MARP/pull/37
Status: PASS

`C19-PLUGIN.tsv` SHA-256: `3c1c0cc3f3b5f964d5bea5f8fca397a258d75cd6f6d872058799820f4d32b805`

## 1. Environment, base, and authority

C19 is the PLUGIN component of E6 SELECT: the §5.4 interface and its isolation proof. It is C++20 with strict `-O2 -Wall -Wextra -Werror` (plus `-Wconversion -Wshadow -Wnull-dereference -Wdouble-promotion -Wformat=2`, the C18 warning set) and builds without warnings. The gate regenerates every artifact below from scratch; `--verify` re-checks the committed manifest and CI regenerates two independent roots and byte-diffs them. C19 does not claim E6-G.

**Which commit and run this report cites.** The citation above names the substantive commit `94f84b5` and CI run `47642411976`, in which every job and every step passed: build, unit suite, clean-root evidence, the committed manifest plus all 24 earlier manifests, two-root byte identity, ASan+UBSan, and the check that a clean-root run rewrites no committed file. The citation is deliberately *not* self-referential. The gate regenerates this report on every run, so a commit that changes only these metadata lines hashes differently by construction; pointing the citation at the newest head would change the head again, forever. Later commits on this branch therefore change only this citation block and the hashes it determines, and the same workflow re-proves every row on each of them. A reader who wants the evidence for the exact head of this pull request should take the newest green `MARP E6 C19 PLUGIN CI` run on the branch; it regenerates the same fourteen rows and byte-identically reproduces everything below except these lines.

## 2. Files added or changed

| file | role |
|---|---|
| `include/mapr/e6/e6_plugin.hpp` | the exact §5.4 interface; header-only |
| `engine/src/e6g/c19_gate.cpp` | this gate: source, link, ldd, and signature checks |
| `engine/src/e6g/c19_min_gate.cpp` | minimal gate binary that runs the default path |
| `engine/tests/e6/plugin_test.cpp` | the interface test and the test-only plugin |
| `engine/Makefile.c19` | isolated build (library archive, gate, min gate, test) |
| `.github/workflows/e6-c19.yml` | `MARP E6 C19 PLUGIN CI` |
| `specs_and_reports/v2/gates/C19-PLUGIN.tsv` | gate rows |
| `specs_and_reports/v2/logs/C19-PLUGIN.log` | exact commands and outputs |
| `specs_and_reports/v2/evidence/C19/SHA256SUMS` | evidence and source manifest |
| `REPORT/E6/C19-PLUGIN-REPORT.md` | this report |

No `engine/src/e6/e6_plugin.cpp` exists. It was not needed: the interface has three virtual functions and no non-inline definition, so a translation unit would contain no code — and a definition file is exactly the production implementation surface C19 must not create. The header is header-only and the gate proves it (`header-only` row: implementation_present=0). CI's `c19-isolation-objects` step compiles a translation unit that includes only the header and confirms `nm` finds no symbol but `main`.

## 3. The interface

```cpp
namespace marp::v2 {
struct Plugin {
    virtual ~Plugin() = default;
    virtual std::string_view id() const = 0;
    virtual Result<std::vector<Candidate>> propose(Source&, const Segment&) = 0;
};
}  // namespace marp::v2
```

This is SPECS §5.4 and §8 verbatim; `Result` and `Candidate` are E2 and E5's frozen types, so the interface introduces no new vocabulary and no new authority. It is abstract (`std::is_abstract_v<Plugin>` is asserted at compile time in the test), cannot be instantiated directly, and has no default constructor path.

## 4. Isolation evidence

Every row below is written by the gate (`engine/src/e6g/c19_gate.cpp`) from the build it is run with; `C19-PLUGIN.log` records each `nm` and `ldd` command and the output the gate parsed.

| check | target | observed | expected | verdict |
|---|---|---|---|---|
| `source-absence` | `include/mapr/e6 engine/src/e6` | `loader=0 registry=0 derived_plugin=0 plugin_token=2 file_type=0 files=11` | `loader=0 registry=0 derived_plugin=0 plugin_token=2 file_type=0` | PASS |
| `header-only` | `include/mapr/e6/e6_plugin.hpp` | `implementation_present=0 includes=3 virtuals=2` | `implementation_present=0 includes=3 virtuals=2` | PASS |
| `link-graph` | `engine/lib/libc19_e6.a` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | PASS |
| `link-graph` | `engine/bin/c19_gate` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | PASS |
| `link-graph` | `engine/bin/c19_min_gate` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | PASS |
| `link-graph` | `engine/bin/c19_test` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | `plugin_symbols=0 loader_symbols=0 nm_exit=0` | PASS |
| `ldd` | `engine/bin/c19_gate` | `libdl=absent ldd_exit=0` | `libdl=absent ldd_exit=0` | PASS |
| `ldd` | `engine/bin/c19_min_gate` | `libdl=absent ldd_exit=0` | `libdl=absent ldd_exit=0` | PASS |
| `ldd` | `engine/bin/c19_test` | `libdl=absent ldd_exit=0` | `libdl=absent ldd_exit=0` | PASS |
| `default-path-signature` | `include/mapr/e6/e6_plan.hpp` | `run_overloads=5 plugin_parameters=0` | `run_overloads=5 plugin_parameters=0` | PASS |
| `default-path-compile-probe` | `engine/src/e6g/c19_probes` | `probes_agreeing=4/4` | `probes_agreeing=4/4` | PASS |
| `gate-binary` | `engine/bin/c19_min_gate` | `default_run_exit=0` | `default_run_exit=0` | PASS |
| `test-only-confinement` | `bin/c19_test bin/c19_gate lib/libc19_e6.a bin/c18_size_worker` | `test_plugin_in_test=18 test_plugin_in_gate=0 test_plugin_in_library=0 test_plugin_in_size_worker=0` | `test_plugin_in_test>=1 test_plugin_in_gate=0 test_plugin_in_library=0 test_plugin_in_size_worker=0` | PASS |
| `no-file-type-branching` | `include/mapr/e6 engine/src/e6` | `file_type_tokens=0` | `file_type_tokens=0` | PASS |

**Source.** Comment and literal bodies are stripped before counting, so the header's own prose (which names `dlopen` and friends only to say they are absent) cannot satisfy or defeat the scan. The only `Plugin` identifier in `include/mapr/e6/` or `engine/src/e6/` is the interface declaration itself; there is no derived class, no registry, no factory, no registration function, and no loader token.

**Link graph.** `nm -C` (defined and undefined) over `lib/libc19_e6.a`, `bin/c19_gate`, `bin/c19_min_gate`, and `bin/c19_test` shows no loader symbol and no plugin implementation symbol. The test binary's `Plugin`-named symbols are the interface's own weak RTTI and the two test-only classes, which appear nowhere else (the `test-only-confinement` row is the proof).

**`ldd`.** No binary lists `libdl`; the loader dependency is absent, not merely unused.

**Default path.** `run(source, policy)` and `run(source, policy, options)` take no `Plugin*`, no `Plugin&`, and no callback. The test asserts this at compile time with `requires` expressions over the overload set, and CI compiles three probes that MUST not compile:

```cpp
run(source, policy, plugin_pointer);
run(source, policy, plugin_reference);
run(source, policy, RunOptions{}, plugin_pointer);
```

**Gate binary.** `bin/c19_min_gate` links the E6 library and executes the real default path on three inputs (empty, one byte, and 1 KiB of zeros); the gate runs it and requires exit 0. It cannot load, link, or require a plugin because it contains no plugin symbol and no loader symbol.

**No file types.** No file-name, extension, or media-type token appears in the C19 header or the E6 library. The scan is word-bounded and comment-stripped, so a compiler spelling such as `__extension__` cannot produce a false positive and a token in prose cannot produce a false negative.

**Two readings of the `link-graph` rows.** glibc 2.34 and later fold `libdl` into `libc`, so `ldd` showing no `libdl` is corroboration rather than the primary proof. The primary proof is `nm`: no `dlopen`, `dlsym`, `dlclose`, or `dlerror` symbol is defined or referenced anywhere in the archive or the three binaries, and the loader tokens are counted on every `nm` line, including the file-local symbols (`t`/`d`) where a plugin implementation's vtable and typeinfo would live. A scan restricted to external symbols would miss exactly the thing this row exists to find.

**Two readings of reproducibility.** `nm` output is recorded as the gate parses it (symbol counts and exit codes, not raw addresses) and `ldd` output is address-stripped, sorted, and deduplicated, because loader addresses differ on every execution and are not evidence. The two-root byte-diff therefore compares stable text. This is also why the manifest hashes the log and the table, not a raw `nm` dump.

**Two readings of `default-path-signature`.** The row counts the five `run` declarations in `e6_plan.hpp` and requires that none of their parameters contains the token `Plugin`. Five is the frozen C18 overload set; the count is exact so that an added plugin-taking overload cannot pass unnoticed. The compile probes are the behavioural half of the same claim: an accepted `Plugin*` argument would make a probe compile, and all three must fail.

**One deliberate admission of a weaker claim.** The `test-only-confinement` row proves that the two test classes' symbols appear in `bin/c19_test` and in no other binary by name, not that no equivalent class could be compiled into a future binary. That is the narrow claim the evidence supports, and it is re-derived on every run.

## 4b. The test-only plugin and what the suite proves

`engine/tests/e6/plugin_test.cpp` defines two file-local `final` classes, `C19TestPlugin` (a fixed `id()` and one exact literal-atom candidate for the requested segment) and `C19LyingPlugin` (a candidate whose `sha256` is wrong while its `verified` flag claims true). Four tests run:

1. `test_interface` — the interface is abstract and a derived implementation compiles and can be held through a `Plugin&`.
2. `test_proposal_enters_the_same_verifier` — `propose()` returns one candidate for the requested range with `verified == false`; E5's `verify_candidate` — the same predicate applied to every E5 candidate — admits it, and the flag is still false afterwards (verification is a predicate over a fresh read, not a plugin mutation). The same proposal, marked verified as E5 marks its own, is placed in a `CandidateSet` and reaches C16's `select`. C16's own diagnostics record `candidates_seen` moving from 0 (no proposal) to a positive count (with the proposal): the proposal is indexed exactly like any other candidate. The selected term is well formed, canonical, and denotes the whole source. It is not the plugin's atom, because for all-zero input C16's `Zero` alternative is genuinely cheaper — a cost decision, not an authority the plugin holds.
3. `test_failed_proposal_is_not_admitted` — the lying proposal reaches the selector (diagnostics `candidates_seen` positive) and the selector fails closed with `Invalid`: never silently dropped, never admitted, never the term. The verifier rejects it independently even though the candidate claims `verified == true`.
4. `test_default_path_takes_no_plugin` — `requires` expressions over the `run` overload set assert at compile time that no overload accepts a `Plugin*` or `Plugin&`, and that `run(source, policy)` and `run(source, policy, RunOptions)` both exist. The suite also prints the binary-level confinement counters the gate reads.

The test binary is not run by any gate; it is the unit suite. No production code references either class.

## 5. What a plugin could and could not do

A `Plugin` implementation — if one existed — could return a `Result` of candidate vectors for a segment. Nothing more. Its proposals would be re-canonicalised by E2 and re-verified against a fresh read of the source range by E5's single predicate `verify_candidate(Source&, const Candidate&)`; only a verified candidate reaches C16's `select`, which re-verifies every alternative it keeps. A proposal that fails verification is never admitted: the selector returns `Invalid` rather than falling back to it, which the test demonstrates with a deliberately lying plugin.

A plugin could not change the wire format (E6 never encodes), introduce file-type semantics (no phase reads a name), bypass verification (the predicate is the only authority), alter `klass` after classification (C17 runs after final canonicalisation and E6-I7 forbids structural change), or be required by a gate (no gate path accepts one). No gate requires a plugin; the default path is the only path.

## 6. Limitations and handoff

C19 supplies the interface and proves its absence from every gate path. It does not select, plan, encode, or write a file, and it makes no E6-G claim: end-to-end exactness, determinism, size bounds, coverage, and the 1-4 GiB fixtures are E6-G's. E6-G is the next work order and starts from the merged C19 head.

The absence proof is a proof about this build graph: the E6 library archive, the gate binaries, and the test binary CI compiled. It is not a claim about an arbitrary future binary that links different objects. The `test-only-confinement` and `link-graph` rows are re-derived on every run for exactly that reason.

## 7. Evidence manifest and verdict

`specs_and_reports/v2/evidence/C19/SHA256SUMS` hashes every file the gate writes (`C19-PLUGIN.tsv`, `C19-PLUGIN.log`, this report) and every C19 source that determines them (`e6_plugin.hpp`, `c19_gate.cpp`, `c19_min_gate.cpp`, `plugin_test.cpp`, `Makefile.c19`, `e6-c19.yml`), plus the frozen `e6_plan.hpp` whose `run` signature is the default-path claim and the E6 specification itself. `--verify` checks it; CI regenerates to a temporary root, byte-diffs two independent roots, and verifies the earlier manifests without altering them.

Rows: 14; every row PASS: yes.

**Verdict: C19 complete.**
