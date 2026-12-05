#include "c16_cases.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_select.hpp"
#include "../../src/e6/size_boundary.hpp"

namespace {

using namespace marp::v2;
using e6g::SelectCase;
using e6_detail::SelectionDiagnostics;

unsigned failures = 0u;

void expect(bool condition, std::string_view name) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << name << '\n';
}

[[nodiscard]] MeasureResult<Ir> run_case(const SelectCase& item,
                                         SelectionDiagnostics* diagnostics = nullptr,
                                         const e6_detail::SelectionTestLimits* limits = nullptr) {
    const Policy policy{5u};
    SpanSource source(std::span<const u8>(item.source));
    const auto identity = provenance(source, policy);
    if (!identity.ok()) return identity.code();
    const SelectionInput input{item.candidates, item.tree, identity.value(), policy, &source};
    return e6_detail::select_checked_with_diagnostics(input, diagnostics, limits);
}

[[nodiscard]] const SelectCase* find_case(const std::vector<SelectCase>& cases,
                                          std::string_view id) {
    for (const SelectCase& item : cases) {
        if (item.id == id) return &item;
    }
    return nullptr;
}

class CollectSink final : public Sink {
public:
    [[nodiscard]] Status write(std::span<const u8> bytes) override {
        output.insert(output.end(), bytes.begin(), bytes.end());
        return {};
    }

    std::vector<u8> output;
};

void test_basic_cases(const std::vector<SelectCase>& cases) {
    const SelectCase* empty = find_case(cases, "empty");
    const SelectCase* one = find_case(cases, "one-byte");
    const SelectCase* exact = find_case(cases, "exact-candidate");
    const SelectCase* repeat = find_case(cases, "concat-repeat");
    const SelectCase* unary = find_case(cases, "same-interval-unary-level");
    expect(empty != nullptr && one != nullptr && exact != nullptr && repeat != nullptr &&
               unary != nullptr,
           "basic case corpus exists");
    if (empty == nullptr || one == nullptr || exact == nullptr || repeat == nullptr ||
        unary == nullptr) {
        return;
    }

    auto empty_result = run_case(*empty);
    expect(empty_result.ok() && empty_result.value().nodes[empty_result.value().root].kind == Kind::Empty,
           "empty input selects Empty");

    auto one_result = run_case(*one);
    expect(one_result.ok() && one_result.value().total_length == BigInt(1u) &&
               one_result.value().nodes[one_result.value().root].kind == Kind::Atom,
           "one byte selects an exact atom");
    if (one_result.ok()) {
        const Ir& selected = one_result.value();
        expect(selected.root == 0u && selected.atoms.size() == 1u &&
                   selected.atoms.front().length == BigInt(1u) &&
                   selected.atoms.front().payload.size() == one->source.size() &&
                   std::equal(selected.atoms.front().payload.begin(),
                              selected.atoms.front().payload.end(), one->source.begin()) &&
                   selected.atoms.front().klass == classify_atom(selected.atoms.front().payload),
               "final classification preserves atom id, length, payload, and selected class");
        auto prepared = PreparedEval::prepare(selected);
        CollectSink sink;
        const Status evaluated = prepared.ok() ? prepared.value().eval_stream(sink) : Status(Code::Invalid);
        expect(evaluated.ok() && sink.output == one->source,
               "post-classification output retains the exact source denotation");
    }

    auto exact_result = run_case(*exact);
    expect(exact_result.ok() && exact_result.value().nodes[exact_result.value().root].kind == Kind::Zero,
           "exactly aligned candidate is admitted");

    SelectionDiagnostics repeat_diagnostics;
    auto repeat_result = run_case(*repeat, &repeat_diagnostics);
    expect(repeat_result.ok() &&
               repeat_result.value().nodes[repeat_result.value().root].kind == Kind::Repeat,
           "bottom-up beam creates and selects Repeat");

    auto unary_result = run_case(*unary);
    expect(unary_result.ok() &&
               unary_result.value().nodes[unary_result.value().root].kind == Kind::Zero,
           "same-interval unary edge across absolute levels is accepted");

    const SelectCase* unaligned = find_case(cases, "unaligned-candidate");
    SelectionDiagnostics unaligned_diagnostics;
    auto unaligned_result = unaligned == nullptr
                                ? MeasureResult<Ir>(MeasureCode::Invalid)
                                : run_case(*unaligned, &unaligned_diagnostics);
    expect(unaligned != nullptr && unaligned_result.ok() &&
               unaligned_diagnostics.candidates_seen == 0u,
           "partial candidate range is not selectable");
}

void test_fail_closed(const std::vector<SelectCase>& cases) {
    const std::array<std::pair<std::string_view, std::string_view>, 4> invalid_cases{{
        {"corrupted-candidate-aborts", "corrupted candidate aborts Invalid"},
        {"wrong-length-candidate-aborts", "wrong-length candidate aborts Invalid"},
        {"noncanonical-candidate-aborts", "noncanonical candidate aborts Invalid"},
        {"invalid-tree-gap", "inconsistent tree is Invalid"},
    }};
    for (const auto& [id, label] : invalid_cases) {
        const SelectCase* item = find_case(cases, id);
        const auto result = item == nullptr ? MeasureResult<Ir>(MeasureCode::Ok)
                                            : run_case(*item);
        expect(item != nullptr && !result.ok() && result.code() == MeasureCode::Invalid,
               label);
    }

    const SelectCase* item = find_case(cases, "one-byte");
    expect(item != nullptr, "source-required case exists");
    if (item == nullptr) return;
    const Policy policy{5u};
    SpanSource source(std::span<const u8>(item->source));
    const auto identity = provenance(source, policy);
    expect(identity.ok(), "source-required provenance generated");
    if (!identity.ok()) return;
    const SelectionInput missing{item->candidates, item->tree, identity.value(), policy, nullptr};
    const auto checked = select_checked(missing);
    const auto normative = select(missing);
    expect(checked.code() == MeasureCode::Io, "checked API preserves missing-source Io");
    expect(!normative.ok() && normative.code() == Code::Invalid,
           "normative API maps missing source to Invalid without a value");

    const std::vector<u8> altered{0xa4u};
    SpanSource altered_source{std::span<const u8>(altered)};
    const SelectionInput mismatch{item->candidates, item->tree, identity.value(),
                                  policy, &altered_source};
    const auto mismatch_result = select_checked(mismatch);
    expect(mismatch_result.code() == MeasureCode::Mismatch,
           "provenance mismatch is preserved as Mismatch");
}

void test_ties_and_beam(const std::vector<SelectCase>& cases) {
    const SelectCase* forward = find_case(cases, "lfsr-tie-forward");
    const SelectCase* reverse = find_case(cases, "lfsr-tie-reverse");
    const SelectCase* beam = find_case(cases, "beam-width-and-candidate-order");
    expect(forward != nullptr && reverse != nullptr && beam != nullptr,
           "tie and beam cases exist");
    if (forward == nullptr || reverse == nullptr || beam == nullptr) return;

    const auto cost_one = estimate_bits_checked(forward->candidates.items[0].fragment);
    const auto cost_257 = estimate_bits_checked(forward->candidates.items[1].fragment);
    expect(cost_one.ok() && cost_257.ok() && cost_one.value() == cost_257.value(),
           "LFSR init 1 and 257 have equal exact estimated cost");

    for (const SelectCase* item : {forward, reverse}) {
        SelectionDiagnostics diagnostics;
        auto result = run_case(*item, &diagnostics);
        expect(result.ok() && result.value().nodes[result.value().root].kind == Kind::Lfsr &&
                   result.value().nodes[result.value().root].lfsr_init == 1u,
               "amended tuple resolves LFSR tie at init independent of candidate order");
        expect(!diagnostics.unresolved_tie,
               "LFSR tie does not reach the unreachable wire-byte component");
    }

    SelectionDiagnostics diagnostics;
    auto beam_result = run_case(*beam, &diagnostics);
    const u64 width = 1u + 5u;
    expect(beam_result.ok() && diagnostics.beam_width == width &&
               diagnostics.max_beam_size <= width && diagnostics.alternatives_pruned > 0u,
           "beam width is enforced while deterministic best alternative remains");
}

void test_exact_identity_collision(const std::vector<SelectCase>& cases) {
    const SelectCase* item = find_case(cases, "canonical-key-truncation-collision");
    expect(item != nullptr && item->candidates.items.size() == 2u,
           "large identity collision case exists");
    if (item == nullptr || item->candidates.items.size() != 2u) return;

    const Ir& first = item->candidates.items[0].fragment;
    const Ir& second = item->candidates.items[1].fragment;
    const std::string first_key = canonical_key(first, first.root);
    const std::string second_key = canonical_key(second, second.root);
    const auto first_fingerprint = e6g::ir_fingerprint(first);
    const auto second_fingerprint = e6g::ir_fingerprint(second);
    expect(first_key.size() == (1u << 20u) && first_key == second_key,
           "E2 canonical_key collision is exactly at its 1 MiB cap");
    expect(first_fingerprint.ok() && second_fingerprint.ok() &&
               first_fingerprint.value() != second_fingerprint.value(),
           "post-order full structure distinguishes the truncated-key collision");

    SelectionDiagnostics first_diagnostics;
    auto first_result = run_case(*item, &first_diagnostics);
    SelectCase reversed = *item;
    std::reverse(reversed.candidates.items.begin(), reversed.candidates.items.end());
    SelectionDiagnostics reverse_diagnostics;
    auto reverse_result = run_case(reversed, &reverse_diagnostics);
    const auto first_selected = first_result.ok()
                                    ? e6g::ir_fingerprint(first_result.value())
                                    : MeasureResult<std::string>(MeasureCode::Invalid);
    const auto reverse_selected = reverse_result.ok()
                                       ? e6g::ir_fingerprint(reverse_result.value())
                                       : MeasureResult<std::string>(MeasureCode::Invalid);
    expect(first_result.ok() && reverse_result.ok() && first_diagnostics.alternatives_admitted >= 3u &&
               reverse_diagnostics.alternatives_admitted >= 3u,
           "both exact alternatives survive dedup under truncated E2 keys");
    expect(first_selected.ok() && reverse_selected.ok() &&
               first_selected.value() == reverse_selected.value(),
           "selection is independent of candidate insertion order after collision");
}

void test_atom_cost_and_size_worker() {
    const std::array<u8, 1> payload{0u};
    auto atom = e6g::atom_term(payload);
    expect(atom.ok(), "single sparse atom constructed");
    if (!atom.ok()) return;
    const auto wire_bytes = e6_detail::size_only(atom.value());
    const auto estimated = estimate_bits_checked(atom.value());
    expect(wire_bytes.ok() && estimated.ok(), "size-only worker returns exact BigInt");
    if (!wire_bytes.ok() || !estimated.ok()) return;
    const auto wire_bits = wire_bytes.value().shl(3u);
    expect(wire_bits.ok(), "wire bit count computed with E1 BigInt");
    if (!wire_bits.ok()) return;
    const auto expected = wire_bits.value().add(BigInt(65u));
    expect(expected.ok() && estimated.value() == expected.value(),
           "Appendix A SPARSE atom estimate plus 64 model bits is exact");
    expect(classify_atom(payload) == 1u, "one-zero-byte provisional class is SPARSE");
    expect(estimate_bits(atom.value()) == estimated.value(),
           "normative estimate_bits matches checked estimate");
    const auto repeated = estimate_bits_checked(atom.value());
    expect(repeated.ok() && repeated.value() == estimated.value(),
           "exact identity cost memoization does not change the estimate");
}

void test_atom_chunking() {
    std::vector<u8> bytes(static_cast<std::size_t>(kAtomMax) + 1u, 0x5au);
    SpanSource source{std::span<const u8>(bytes)};
    const Policy policy{5u};
    const auto identity = provenance(source, policy);
    expect(identity.ok(), "multi-atom provenance generated");
    if (!identity.ok()) return;
    CandidateSet candidates;
    const BigInt length(static_cast<u64>(bytes.size()));
    const std::vector<Segment> tree{{BigInt::zero(), length, 0u, 0u}};
    const SelectionInput input{candidates, tree, identity.value(), policy, &source};
    SelectionDiagnostics diagnostics;
    const auto selected = e6_detail::select_checked_with_diagnostics(input, &diagnostics);
    expect(selected.ok() && selected.value().total_length == length &&
               selected.value().atoms.size() == 2u && diagnostics.atom_chunks_used == 2u,
           "residual atom alternative streams in two canonical one-MiB chunks");
    if (selected.ok()) {
        for (const Atom& atom : selected.value().atoms) {
            expect(!atom.payload.empty() && atom.payload.size() <= kAtomMax,
                   "every emitted atom respects the frozen one-MiB limit");
        }
        expect(check_canonical(selected.value()).ok() &&
                   verify_atom_digests(selected.value()).ok(),
               "split atom result remains canonical and digest-valid");
    }
}

class GeneratedZeroSource final : public Source {
public:
    explicit GeneratedZeroSource(u64 length) : length_(length) {}
    [[nodiscard]] BigInt size() const noexcept override { return BigInt(length_); }
    [[nodiscard]] MeasureCode read(const BigInt& offset,
                                   std::span<u8> destination) const noexcept override {
        const auto start = offset.to_u64_checked();
        if (!start.has_value() || *start > length_ ||
            static_cast<u64>(destination.size()) > length_ - *start) {
            return MeasureCode::Io;
        }
        std::fill(destination.begin(), destination.end(), 0u);
        return MeasureCode::Ok;
    }

private:
    u64 length_;
};

void test_large_single_leaf_and_high_level() {
    constexpr u64 kLength = 65ull << 20u;
    constexpr u8 kLevel = 6u;
    GeneratedZeroSource source(kLength);
    const Policy policy{5u};
    const auto identity = provenance(source, policy);
    auto zero = e6g::zero_term(BigInt(kLength));
    expect(identity.ok() && zero.ok(), "large generated source and Zero candidate prepared");
    if (!identity.ok() || !zero.ok()) return;
    CandidateSet candidates;
    const std::vector<Segment> tree{{BigInt::zero(), BigInt(kLength), 0u, kLevel}};
    candidates.items.push_back(e6g::candidate_for(tree.front(), std::move(zero.value())));
    const SelectionInput input{candidates, tree, identity.value(), policy, &source};
    e6_detail::SelectionTestLimits limits;
    limits.override_atom_budget = true;
    limits.atom_budget = 0u;
    SelectionDiagnostics diagnostics;
    const auto selected = e6_detail::select_checked_with_diagnostics(input, &diagnostics, &limits);
    expect(selected.ok() && selected.value().total_length == BigInt(kLength) &&
               selected.value().nodes[selected.value().root].kind == Kind::Zero &&
               diagnostics.atom_chunks_used == 0u,
           "65 MiB single leaf at absolute level 6 selects without materializing fallback");
}

void test_permuted_commutative_children() {
    const std::array<u8, 1> left_payload{0x11u};
    const std::array<u8, 1> right_payload{0x22u};
    auto left = e6g::atom_term(left_payload);
    auto right = e6g::atom_term(right_payload);
    expect(left.ok() && right.ok(), "XOR atoms constructed");
    if (!left.ok() || !right.ok()) return;

    const auto make_xor = [&left, &right](bool reverse) -> MeasureResult<Ir> {
        Ir ir;
        ir.atoms = left.value().atoms;
        const u32 atom_offset = static_cast<u32>(ir.atoms.size());
        ir.atoms.insert(ir.atoms.end(), right.value().atoms.begin(), right.value().atoms.end());
        ir.nodes = left.value().nodes;
        Node right_node = right.value().nodes.front();
        right_node.a = BigInt(atom_offset);
        const u32 right_id = static_cast<u32>(ir.nodes.size());
        ir.nodes.push_back(std::move(right_node));
        Node root;
        root.kind = Kind::Xor;
        root.args = reverse ? std::vector<u32>{right_id, left.value().root}
                            : std::vector<u32>{left.value().root, right_id};
        root.length = BigInt(1u);
        ir.root = static_cast<u32>(ir.nodes.size());
        ir.nodes.push_back(std::move(root));
        ir.total_length = BigInt(1u);
        const auto canonical = canon(ir);
        if (!canonical.ok()) {
            return canonical.code() == Code::Limit ? MeasureCode::Limit : MeasureCode::Invalid;
        }
        return canonical.value();
    };

    auto forward = make_xor(false);
    auto reverse = make_xor(true);
    expect(forward.ok() && reverse.ok(), "XOR candidates canonicalized in both orders");
    if (!forward.ok() || !reverse.ok()) return;
    const auto forward_id = e6g::ir_fingerprint(forward.value());
    const auto reverse_id = e6g::ir_fingerprint(reverse.value());
    expect(forward_id.ok() && reverse_id.ok() && forward_id.value() == reverse_id.value(),
           "commutative child permutation has one exact canonical identity");

    SelectCase item;
    item.id = "xor-child-order";
    item.source = {0x33u};
    item.tree.push_back(Segment{BigInt::zero(), BigInt(1u), 0u, 0u});
    item.candidates.items.push_back(e6g::candidate_for(item.tree.front(), forward.value()));
    item.candidates.items.push_back(e6g::candidate_for(item.tree.front(), reverse.value()));
    SelectionDiagnostics diagnostics;
    const auto result = run_case(item, &diagnostics);
    std::reverse(item.candidates.items.begin(), item.candidates.items.end());
    SelectionDiagnostics reversed_diagnostics;
    const auto reversed_result = run_case(item, &reversed_diagnostics);
    const auto result_fingerprint = result.ok() ? e6g::ir_fingerprint(result.value())
                                                 : MeasureResult<std::string>(MeasureCode::Invalid);
    const auto reversed_fingerprint = reversed_result.ok()
                                          ? e6g::ir_fingerprint(reversed_result.value())
                                          : MeasureResult<std::string>(MeasureCode::Invalid);
    expect(result.ok() && reversed_result.ok() && diagnostics.alternatives_admitted == 2u &&
               reversed_diagnostics.alternatives_admitted == 2u && result_fingerprint.ok() &&
               reversed_fingerprint.ok() &&
               result_fingerprint.value() == reversed_fingerprint.value(),
           "permuted equivalent candidates collapse without input-order influence");
}

}  // namespace

int main() {
    const std::vector<SelectCase> cases = e6g::make_select_cases();
    test_basic_cases(cases);
    test_fail_closed(cases);
    test_ties_and_beam(cases);
    test_exact_identity_collision(cases);
    test_atom_cost_and_size_worker();
    test_atom_chunking();
    test_large_single_leaf_and_high_level();
    test_permuted_commutative_children();
    if (failures != 0u) {
        std::cerr << "C16 unit tests: " << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "C16 unit tests: PASS\n";
    return 0;
}
