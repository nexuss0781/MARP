# C19 — PLUGIN — End-to-End Prompt (Local-first, CI-validated)

**Work item:** C19 `PLUGIN` — sub-component 4 of 4 of **E6 SELECT** (MARP2-E6). It closes the optional-accelerator contract and proves absence from every gate path.
**Repository/workspace:** You have the full MARP project workspace (complete repo, specs, history, reports). Work inside that project.
**Base:** the latest **`h2-gates`** head **after the C18 PLAN PR is merged green**.
**Depends on:** C16/C17/C18 surfaces. **C19 MUST NOT link E7, a plugin implementation, or a dynamic loader into the E6 library or any gate binary.**
**Language:** C++20 only. No Python. No third-party libraries beyond GoogleTest (tests) and what the project already uses. Strict `-O2 -Wall -Wextra -Werror`.
**Required outcome:** C19 is complete only when its acceptance checklist is satisfied by a **green GitHub Actions CI run** with implementation, tests, harness-generated evidence/log/manifest, and report committed and pushed, **and a pull request against `h2-gates` is open**. Do not self-merge. C19 does **not** claim E6-G.

You are an autonomous agent with shell, file, git, and GitHub CLI access. Work independently. If the spec is ambiguous, choose the narrowest interpretation consistent with `SPECS/COMPONENTS/e6-select/SPECS.md` §5.4 and §10, implement it, and record the decision in the report.

> **Boundary:** C19 is the interface and its isolation proof. It is not a plugin implementation, a registry, a loader, or a gate feature. No gate may require a plugin.

---

## 1. Mission

1. Provide the exact §5.4 `Plugin` interface.
2. Keep plugins disabled by default and in every gate run.
3. Prove no plugin is implemented, registered, loaded, or linked into the E6 library or gate.
4. Prove a plugin proposal, if one existed, would enter the same verification predicate and selector — never bypass verification, change the wire format, introduce file-type semantics, or alter `klass` after classification.

---

## 2. Normative interface

```cpp
namespace marp::v2 {

struct Plugin {
    virtual ~Plugin() = default;
    virtual std::string_view id() const = 0;
    virtual Result<std::vector<Candidate>> propose(Source&, const Segment&) = 0;
};

}  // namespace marp::v2
```

Rules:

- The header is part of E6's public surface; it may be included by the library.
- The default `run` path does not accept, construct, discover, or call a `Plugin`.
- There is no registration function, global registry, factory, `dlopen`/`dlsym`/`LoadLibrary`, or path-based loader.
- A plugin cannot change the wire format, bypass verification, be required by any gate, or alter `klass` after classification.
- No file-name, extension, or media-type branching anywhere in C19.

---

## 3. What to build

- `include/mapr/e6/e6_plugin.hpp` — the exact interface above.
- `engine/src/e6/e6_plugin.cpp` — only if a non-inline definition is needed; otherwise header-only with no implementation.
- A test-only plugin in `engine/tests/e6/plugin_test.cpp`, compiled **only** into the test binary, not the library or gate. It demonstrates:
  - `id()` returns a fixed string;
  - `propose()` returns a candidate vector;
  - the candidate would enter the C16 verifier and selector (the test may call the verifier directly, but must not add a production plugin path);
  - a proposal that fails verification is not admitted.
- No production plugin implementation, no registration, no loader.

If the C16/C18 surfaces do not expose a testable "proposal enters the same verifier" path without adding a plugin hook to `run`, do **not** add one. Record that the production surface has no plugin path, and test the interface's contract (abstract methods, no loader) only. The absence proof is the deliverable.

---

## 4. Isolation proof (the substance of C19)

The gate/workflow must prove:

1. **Source:** no `dlopen`, `dlsym`, `LoadLibrary`, `GetProcAddress`, plugin registry, plugin factory, or path-based plugin discovery in `include/mapr/e6/` or `engine/src/e6/`.
2. **Link graph:** `nm -C` / `nm -u` on the E6 library and every gate binary shows no plugin implementation symbol, no `dlopen`/`dlsym`, and no `libdl` dependency (`ldd`).
3. **Default path:** `run(source, policy)` and `run(source, policy, options)` have no `Plugin*`, `Plugin&`, or plugin callback parameter, and no branch that constructs a plugin.
4. **Gate:** the E6 gate binary does not load a plugin, does not link a test plugin, and does not require one. The test-only plugin is confined to the test binary.
5. **No file-type semantics:** no extension/media-type/name branching in the C19 header or library.

If any production plugin path already exists, remove it rather than documenting it as optional. The spec allows the interface, not an active accelerator.

---

## 5. Tests and evidence

### 5.1 Tests

- The interface is abstract: a `Plugin` cannot be instantiated directly.
- A test-only implementation compiles and its `id`/`propose` return the expected values.
- The production library and gate do not reference the test plugin.
- A failed proposal is not admitted by the verifier (if a verifier-only test path is available without a production hook).
- Source-level absence checks pass.

### 5.2 Evidence

Write from the gate process, never by hand:

```text
specs_and_reports/v2/gates/C19-PLUGIN.tsv
specs_and_reports/v2/logs/C19-PLUGIN.log
specs_and_reports/v2/evidence/C19/SHA256SUMS
REPORT/E6/C19-PLUGIN-REPORT.md
```

`C19-PLUGIN.tsv` columns:

```text
check  target  observed  expected  verdict  log
```

Rows cover: source absence, link graph, `ldd`, default-path signature, gate binary, test-only confinement, no file-type branching. `C19-PLUGIN.log` records the exact commands and outputs (`nm`, `ldd`, `grep`) used.

`SHA256SUMS` hashes every evidence/log/report file the gate writes and every C19 source file. The gate supports `--verify` and `--out-root`; CI regenerates to a temporary root and byte-diffs.

---

## 6. Build and CI

- Add `engine/Makefile.c19` (isolated) and `.github/workflows/e6-c19.yml`, named `MARP E6 C19 PLUGIN CI`.
- The workflow must:
  1. **Source absence:** reject `dlopen`, `dlsym`, `LoadLibrary`, plugin registry/factory, path-based loader, and file-type branching in the E6 library.
  2. **Link absence:** build the E6 library and a minimal gate binary; `nm` and `ldd` show no plugin symbol and no `libdl`.
  3. **Default path:** compile-time check that `run` has no plugin parameter; no plugin construction in the default path.
  4. **Test-only plugin:** build/run `bin/c19_test` with the test plugin; the production library/gate targets do not link it.
  5. **Build** with `-O2 -Wall -Wextra -Werror`; no warnings.
  6. **Gate:** `bin/c19_gate --out-root "$RUNNER_TEMP/c19"`; require exit 0 and every row `PASS`.
  7. **Verify and repeat-diff** every artifact.
  8. **Sanitizers:** ASan+UBSan on the test/gate suite; no findings.
  9. **Earlier manifests:** verify C17, C16, C18, and the inherited E0–E5/H3 manifests; do not alter them.
- Timeout: 10 minutes. No build artifacts committed.

---

## 7. Deliverables

```text
include/mapr/e6/e6_plugin.hpp
engine/src/e6/e6_plugin.cpp            (only if needed; otherwise omit)
engine/src/e6g/c19_gate.cpp
engine/tests/e6/plugin_test.cpp
engine/Makefile.c19
.github/workflows/e6-c19.yml
specs_and_reports/v2/gates/C19-PLUGIN.tsv
specs_and_reports/v2/logs/C19-PLUGIN.log
specs_and_reports/v2/evidence/C19/SHA256SUMS
REPORT/E6/C19-PLUGIN-REPORT.md
```

---

## 8. Report (`REPORT/E6/C19-PLUGIN-REPORT.md`)

Include:

1. Environment, base branch, head SHA, authoritative CI run ID and URL.
2. Files added/changed; whether a `.cpp` was needed.
3. The exact interface and why it is header-only or has a definition.
4. Isolation evidence: source grep, `nm`, `ldd`, default-path signature, gate binary, test-only confinement.
5. What a plugin could and could not do; confirmation that no gate requires one.
6. Limitations and handoff: C19 does not select, plan, encode, or claim E6-G. E6-G is the next work order.
7. Evidence manifest summary and the exact verdict: **C19 complete** or **C19 BLOCKED/FAIL** with reasons.

---

## 9. Acceptance checklist (green in CI)

- [ ] Exact §5.4 `Plugin` interface; abstract; no production implementation.
- [ ] No registration, factory, loader, `dlopen`/`dlsym`, or path-based discovery.
- [ ] Default `run` path has no plugin parameter or construction.
- [ ] Gate binary loads/links/requires no plugin; test plugin confined to the test binary.
- [ ] A failed proposal is not admitted by the verifier (or the production surface has no proposal path, recorded).
- [ ] No file-name/extension/media-type branching.
- [ ] Build warning-free; tests pass; ASan/UBSan clean.
- [ ] Evidence gate-written, `--verify`-able, repeat-diff clean; earlier manifests green.
- [ ] Report committed with the exact CI run and a clear **C19 complete** verdict.
- [ ] Pull request against `h2-gates`; not self-merged.

---

## 10. Open the pull request

```bash
gh auth switch --user nexuss0781
git push -u origin HEAD

gh pr create \
  --repo nexuss0781/MARP \
  --base h2-gates \
  --head "$(git branch --show-current)" \
  --title "C19 PLUGIN: interface and absence proof" \
  --body-file REPORT/E6/C19-PLUGIN-REPORT.md
```

- Base is `h2-gates`, never `master`.
- The PR body links the authoritative green CI run and states that the committed evidence matches it.
- If a PR for this branch exists, push and edit it; do not duplicate.
- **Do not self-merge.** Record the PR URL in the report and the final message.

**C19 is complete only when the checklist is satisfied by green CI with committed evidence and the PR is open. E6-G is the final work order and starts from the merged C19 head.**
