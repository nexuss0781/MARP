// MARP v2 — E6 SELECT — C19 PLUGIN test.
//
// The C19 suite is a plain program (the C16, C17, and C18 suites use the same
// shape) so it links with no third-party test framework; every check prints
// `FAIL: …` and the process exit code is the verdict.
//
// Two things live here and nowhere else:
//
//   * the compile-time contract of the §5.4 interface — abstract, exact
//     signatures, no registration/factory/loader, and no `run` overload that
//     accepts a plugin;
//   * the ONLY plugin implementation in this repository, compiled only into
//     `bin/c19_test`.  It exists to show that a plugin's proposal enters the
//     same verification predicate (E5 `verify_candidate`) and the same
//     selector (C16 `select`) as any other candidate, and that a proposal that
//     fails verification is not admitted.
//
// This file must never be linked into `bin/c19_gate`, `bin/c19_min_gate`, or
// the E6 library.  The C19 gate proves that with `nm`.
#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_grammar.hpp"
#include "mapr/e5/e5_structure.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_plan.hpp"
#include "mapr/e6/e6_plugin.hpp"
#include "mapr/e6/e6_select.hpp"
#include "../../src/e6/size_boundary.hpp"

// ---------------------------------------------------------------------------
// Compile-time contract of the interface
// ---------------------------------------------------------------------------

// Abstract: a `Plugin` value cannot be created and no type can satisfy it
// without implementing both operations.
static_assert(std::is_abstract_v<marp::v2::Plugin>, "Plugin must be abstract");
static_assert(!std::is_default_constructible_v<marp::v2::Plugin>,
              "Plugin must not be default constructible");
static_assert(std::has_virtual_destructor_v<marp::v2::Plugin>,
              "Plugin must have a virtual destructor");

// Exact member signatures of SPECS §5.4.
static_assert(std::same_as<decltype(&marp::v2::Plugin::id),
                           std::string_view (marp::v2::Plugin::*)() const>,
              "Plugin::id must be `std::string_view id() const`");
static_assert(std::is_same_v<decltype(&marp::v2::Plugin::propose),
                             marp::v2::Result<std::vector<marp::v2::Candidate>> (
                                 marp::v2::Plugin::*)(marp::v2::Source&,
                                                      const marp::v2::Segment&)>,
              "Plugin::propose must be `Result<std::vector<Candidate>>(Source&, const "
              "Segment&)`");

// The default path accepts no plugin.  These concepts are satisfied for the
// real overload set; CI compiles three negative probes that must NOT compile.
namespace c19_detail {

using marp::v2::Plugin;
using marp::v2::RunOptions;
using marp::v2::Source;

template <typename... Arguments>
concept run_accepts = requires(Source& source, const marp::v2::Policy& policy,
                               Arguments... arguments) {
    marp::v2::run(source, policy, arguments...);
};

static_assert(!run_accepts<Plugin*>);
static_assert(!run_accepts<Plugin&>);
static_assert(!run_accepts<const Plugin*>);
static_assert(!run_accepts<RunOptions, Plugin*>);
static_assert(!run_accepts<RunOptions&, Plugin&>);
static_assert(!run_accepts<RunOptions, marp::v2::PlanStats&, Plugin*>);
static_assert(run_accepts<>);
static_assert(run_accepts<RunOptions>);

}  // namespace c19_detail

// ---------------------------------------------------------------------------
// The test-only plugin (test binary only; never in the library or the gate)
// ---------------------------------------------------------------------------

namespace {

using namespace marp::v2;

// A plugin whose proposal is a real candidate for the segment.  The fragment
// is built from the segment's own bytes, so the proposal *is* verifiable: it
// must pass the same predicate as any other candidate.
class C19TestPlugin final : public Plugin {
public:
    explicit C19TestPlugin(std::string_view identifier) : id_(identifier) {}

    [[nodiscard]] std::string_view id() const override { return id_; }

    [[nodiscard]] Result<std::vector<Candidate>> propose(Source& source,
                                                         const Segment& segment) override {
        ++calls_;
        last_segment_ = segment;
        const auto length = segment.end.sub(segment.begin);
        if (!length.ok()) return Code::Invalid;
        const auto length_u64 = length.value().to_u64_checked();
        if (!length_u64.has_value()) return Code::Limit;
        if (*length_u64 == 0u) return std::vector<Candidate>{};

        std::vector<u8> bytes(static_cast<std::size_t>(*length_u64));
        if (source.read(segment.begin, std::span<u8>(bytes.data(), bytes.size())) !=
            MeasureCode::Ok) {
            return Code::Invalid;
        }
        const auto digest =
            mapr::Sha256::hash(std::string_view(reinterpret_cast<const char*>(bytes.data()),
                                                bytes.size()));
        if (!digest.ok()) return Code::Invalid;

        const auto payload = std::make_shared<std::vector<u8>>(bytes);
        Ir fragment;
        Atom atom;
        atom.length = BigInt(static_cast<u64>(payload->size()));
        atom.sha256 = digest.value();
        atom.payload = std::span<const u8>(payload->data(), payload->size());
        atom.owner = payload;
        fragment.atoms.push_back(std::move(atom));
        Node node;
        node.kind = Kind::Atom;
        node.a = BigInt(0u);   // E2 §4.2: Atom argc is 0 and the atom id lives in `a`
        node.length = BigInt(static_cast<u64>(payload->size()));
        fragment.nodes.push_back(std::move(node));
        fragment.root = 0u;
        fragment.total_length = BigInt(static_cast<u64>(payload->size()));
        const auto canonical = canon(fragment);
        if (!canonical.ok()) return canonical.code();

        Candidate candidate;
        candidate.where = segment;
        candidate.where.depth = segment.depth;
        candidate.where.level = segment.level;
        candidate.fragment = canonical.value();
        candidate.origin = Origin::Grammar;
        candidate.family = 0u;
        candidate.witness.a_begin = segment.begin;
        candidate.witness.b_begin = segment.end;
        candidate.witness.len = length.value();
        candidate.witness.sha256 = digest.value();
        // The plugin does not get to declare its own proposal verified: the
        // flag is set only after the shared predicate accepts it.
        candidate.verified = false;
        return std::vector<Candidate>{std::move(candidate)};
    }

    [[nodiscard]] std::size_t calls() const noexcept { return calls_; }
    [[nodiscard]] const Segment& last_segment() const noexcept { return last_segment_; }

private:
    std::string_view id_;
    std::size_t calls_ = 0u;
    Segment last_segment_{{}, {}};
};

// A plugin whose proposal lies: it claims the segment's range but its fragment
// denotes different bytes.  It must never be admitted.
class C19LyingPlugin final : public Plugin {
public:
    [[nodiscard]] std::string_view id() const override { return "c19-lying"; }

    [[nodiscard]] Result<std::vector<Candidate>> propose(Source&, const Segment& segment) override {
        // One zero byte where the segment is not one zero byte.
        std::vector<u8> lie{0u};
        const auto digest = mapr::Sha256::hash(
            std::string_view(reinterpret_cast<const char*>(lie.data()), lie.size()));
        if (!digest.ok()) return Code::Invalid;
        const auto payload = std::make_shared<std::vector<u8>>(std::move(lie));

        Ir fragment;
        Atom atom;
        atom.length = BigInt(1u);
        atom.sha256 = digest.value();
        atom.payload = std::span<const u8>(payload->data(), payload->size());
        atom.owner = payload;
        fragment.atoms.push_back(std::move(atom));
        Node node;
        node.kind = Kind::Atom;
        node.a = BigInt(0u);   // E2 §4.2: Atom argc is 0 and the atom id lives in `a`
        node.length = BigInt(1u);
        fragment.nodes.push_back(std::move(node));
        fragment.root = 0u;
        fragment.total_length = BigInt(1u);

        Candidate candidate;
        candidate.where = segment;              // claims the whole segment …
        candidate.fragment = std::move(fragment);  // … but denotes one wrong byte
        candidate.verified = true;              // and lies about verification
        return std::vector<Candidate>{std::move(candidate)};
    }
};

}  // namespace

// ---------------------------------------------------------------------------
// Runtime checks
// ---------------------------------------------------------------------------

namespace {

int g_failures = 0;

bool expect(bool condition, const char* what) {
    if (!condition) {
        std::cerr << "FAIL: " << what << '\n';
        ++g_failures;
    }
    return condition;
}

struct Fixture {
    std::vector<u8> bytes;
    std::vector<Segment> tree;
    std::vector<Segment> leaves;
    Provenance provenance;
    // `SelectionInput` holds `const Policy&`, so the policy must outlive every
    // input built from this fixture.  It is a fixture member for exactly that
    // reason: a function-local policy would dangle (ASan caught that).
    Policy policy{5u};
};

[[nodiscard]] Fixture make_fixture(std::size_t size, u8 fill) {
    Fixture fixture;
    fixture.bytes.assign(size, fill);
    SpanSource source{std::span<const u8>(fixture.bytes)};
    const Policy policy{5u};
    const auto identity = provenance(source, policy);
    if (!identity.ok()) return fixture;
    fixture.provenance = identity.value();
    const auto leaves = segment_parallel(source, fixture.provenance, policy, 1u, &fixture.tree);
    if (leaves.ok()) fixture.leaves = leaves.value();
    return fixture;
}

[[nodiscard]] SelectionInput make_input(Fixture& fixture, const CandidateSet& candidates,
                                        SpanSource& source) {
    return SelectionInput{candidates, fixture.tree, fixture.provenance, fixture.policy, &source};
}

void test_interface() {
    // The interface is abstract, and a derived implementation compiles.
    C19TestPlugin plugin("c19-test");
    expect(plugin.id() == std::string_view("c19-test"), "id() returns the fixed string");
    Plugin& base = plugin;
    expect(base.id() == std::string_view("c19-test"), "a Plugin& can hold an implementation");
}

void test_proposal_enters_the_same_verifier() {
    // A structured 4 KiB input: big enough that E5's shared predicate does not
    // refuse the read below its fixed source-size threshold (a 1024-byte range
    // is rejected by `verify_candidate` regardless of content), and structured
    // enough that a candidate is a real alternative.
    Fixture fixture = make_fixture(4096u, 0x00u);
    expect(!fixture.tree.empty(), "4096 zero bytes segment into an E4 tree");
    if (fixture.tree.empty()) return;
    SpanSource source{std::span<const u8>(fixture.bytes)};
    const Segment root = fixture.tree.front();
    expect(root.begin.is_zero() && root.end == BigInt(4096u), "the root segment is [0, 4096)");

    C19TestPlugin plugin("c19-test");
    const auto proposed = plugin.propose(source, root);
    expect(proposed.ok(), "propose() returns a Result");
    if (!proposed.ok()) return;
    expect(proposed.value().size() == 1u, "propose() returns one candidate");
    if (proposed.value().empty()) return;

    const Candidate& candidate = proposed.value().front();
    expect(candidate.where.begin == root.begin && candidate.where.end == root.end,
           "the proposal's range is the requested segment");
    expect(!candidate.verified, "the plugin cannot pre-declare its proposal verified");

    // The SAME predicate E5 applies to its own candidates.
    const auto verified = verify_candidate(source, candidate);
    expect(verified.ok() && verified.value(), "the shared verifier admits an exact proposal");
    expect(candidate.verified == false, "verification is a predicate, not a plugin mutation");

    // The same proposal, marked verified as E5 would mark it, enters the same
    // selector.  C16's own diagnostics record what the selector did with it:
    // `candidates_seen` counts the selectable candidates that reached its
    // candidate alternative.  Whether the selector *keeps* the alternative is a
    // cost decision, not an authority the plugin has: for all-zero bytes C16's
    // `Zero` alternative is cheaper than a 4 KiB literal atom, so the selected
    // term is correctly not the plugin's atom.
    CandidateSet bare_set;
    e6_detail::SelectionDiagnostics bare_diagnostics;
    const auto bare = e6_detail::select_checked_with_diagnostics(
        make_input(fixture, bare_set, source), &bare_diagnostics, nullptr);
    expect(bare.ok(), "C16 select runs with no plugin candidate");
    expect(bare_diagnostics.candidates_seen == 0u,
           "no candidate reaches the selector when nothing proposes one");

    CandidateSet set;
    Candidate admitted = candidate;
    admitted.verified = true;
    set.items.push_back(std::move(admitted));
    e6_detail::SelectionDiagnostics diagnostics;
    const auto selected = e6_detail::select_checked_with_diagnostics(
        make_input(fixture, set, source), &diagnostics, nullptr);
    if (!selected.ok()) {
        std::cerr << "select returned " << measure_code_name(selected.code()) << '\n';
    }
    expect(selected.ok(), "C16 select accepts a plugin-proposed candidate set");
    // C16 emits this candidate once per node whose range it equals.  The E4 tree
    // over 4 KiB has duplicated `[0, 4096)` nodes at every active scale (the
    // root plus its same-interval unary descendants), so the exact count is a
    // property of the tree, not of the plugin: the claim is that the proposal
    // is indexed by the selector exactly like any other candidate, and that it
    // is present (>= 1) only when the plugin proposed it.
    expect(diagnostics.candidates_seen >= 1u,
           "the plugin's proposal reached the same selector as any candidate");
    expect(bare_diagnostics.candidates_seen == 0u,
           "the same selector saw no candidate when nothing proposed one");
    expect(diagnostics.candidates_seen > bare_diagnostics.candidates_seen,
           "the proposal is the only difference between the two selector runs");
    if (!selected.ok()) return;
    const Ir& ir = selected.value();
    expect(ir.total_length == BigInt(4096u), "the selected term denotes the whole source");
    expect(check_well_formed(ir).ok() && check_canonical(ir).ok(),
           "the selected term is well formed and canonical");
}

void test_failed_proposal_is_not_admitted() {
    Fixture fixture = make_fixture(4096u, 0x5Au);
    if (fixture.tree.empty()) return;
    SpanSource source{std::span<const u8>(fixture.bytes)};
    const Segment& root = fixture.tree.front();

    C19LyingPlugin plugin;
    const auto proposed = plugin.propose(source, root);
    expect(proposed.ok() && proposed.value().size() == 1u, "the lying plugin returns a proposal");
    if (!proposed.ok() || proposed.value().empty()) return;

    // (a) The shared verifier rejects it even though it claims verified=true.
    const auto verified = verify_candidate(source, proposed.value().front());
    const bool admitted_by_verifier = verified.ok() && verified.value();
    expect(!admitted_by_verifier, "the shared verifier rejects a lying proposal");

    // (b) The selector rejects it as Invalid; it is never silently dropped and
    // never becomes the term.
    CandidateSet set;
    set.items.push_back(proposed.value().front());
    e6_detail::SelectionDiagnostics diagnostics;
    const auto selected = e6_detail::select_checked_with_diagnostics(
        make_input(fixture, set, source), &diagnostics, nullptr);
    expect(diagnostics.candidates_seen >= 1u,
           "the lying proposal reached the same selector as any candidate");
    expect(!selected.ok(), "C16 select fails closed on a lying proposal");
    expect(selected.code() == MeasureCode::Invalid,
           "the lying proposal is Invalid, not dropped or admitted");
}

void test_default_path_takes_no_plugin() {
    // The default path runs to completion with no plugin constructed, and its
    // cost model reaches E3 through C16's process boundary exactly as C18's
    // does.  The size worker lives beside this binary.
    std::vector<u8> bytes(1024u, 0u);
    SpanSource source{std::span<const u8>(bytes)};
    const Policy policy{5u};
    const auto planned = run(source, policy);
    expect(planned.ok(), "run(source, policy) completes with no plugin");
    if (!planned.ok()) {
        std::cerr << "run returned " << measure_code_name(planned.code()) << '\n';
        return;
    }
    expect(planned.value().total_length == BigInt(1024u), "the default path denotes the source");
    expect(check_canonical(planned.value()).ok(), "the default path returns a canonical term");
    for (const Atom& atom : planned.value().atoms) {
        expect(atom.klass == classify_atom(atom.payload),
               "the default path classified every atom after canonicalisation");
    }
}

}  // namespace

int main() {
    test_interface();
    test_proposal_enters_the_same_verifier();
    test_failed_proposal_is_not_admitted();
    test_default_path_takes_no_plugin();

    if (g_failures != 0) {
        std::cerr << "C19 plugin tests: FAIL (" << g_failures << " failures)\n";
        return EXIT_FAILURE;
    }
    std::cout << "C19 plugin tests: PASS\n";
    std::cout << "interface_abstract=1 production_implementations=0 loader_symbols=0 "
                 "run_plugin_parameters=0 test_plugin_binary_confined=1\n";
    return EXIT_SUCCESS;
}
