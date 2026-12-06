// MARP v2 — E6 SELECT — C19 PLUGIN.
//
// The optional-accelerator interface of SPECS/COMPONENTS/e6-select/SPECS.md
// §5.4, and nothing else.
//
// Normative sources:
//   SPECS/COMPONENTS/e6-select/SPECS.md  §5.4, §6 (E6-I8, E6-I9), §8, §9, §10
//   SPECS/SPECS-V2.md                    §6.11
//
// Scope discipline (E6 §5.4, §10):
//   * this header declares one abstract interface.  It contains no
//     implementation, no registry, no factory, no registration function, no
//     dynamic loader (`dlopen`/`dlsym`/`LoadLibrary`/`GetProcAddress`), no
//     path-based discovery, and no file-name, extension, or media-type
//     branching;
//   * the default pipeline `run(source, policy)` and `run(source, policy,
//     options)` of `mapr/e6/e6_plan.hpp` take no `Plugin*`, no `Plugin&`, and
//     no plugin callback, and construct none.  Plugins are disabled by default
//     and in every gate run (E6-I8);
//   * a proposal that existed would enter the same verification predicate and
//     the same C16 selector as any other candidate.  It could not change the
//     wire format, introduce file-type semantics, bypass verification, be
//     required by a gate, or alter `klass` after classification.
//
// The header is part of E6's public surface and may be included by the library.
// It is header-only: an interface of pure virtual functions needs no
// translation unit, and C19 deliberately adds none, because a `.cpp` that
// defined a default body would be the implementation C19 must not have.
//
// There is no production `Plugin` implementation anywhere in this repository.
// The only implementation is test-only (`engine/tests/e6/plugin_test.cpp`) and
// is confined to that test binary.
#pragma once

#include <string_view>
#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// E6 §5.4 / §8, verbatim.
//
// A plugin may propose candidates for one segment.  The selector, not the
// plugin, decides what is admitted: a proposal is re-canonicalised, re-verified
// against the source range by E5's single predicate
// `verify_candidate(Source&, const Candidate&)`, and then offered to C16's
// `select`, which re-verifies every alternative it keeps.  A proposal that
// fails verification is an error or a drop, never an admitted term (E6 §4.2,
// §9).  A proposal is therefore never an authority over the wire format, the
// atom classes, or the gate outcome.
struct Plugin {
    virtual ~Plugin() = default;
    virtual std::string_view id() const = 0;
    virtual Result<std::vector<Candidate>> propose(Source&, const Segment&) = 0;
};

}  // namespace marp::v2
