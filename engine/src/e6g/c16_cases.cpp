#include "c16_cases.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"

namespace e6g {
namespace {

using namespace marp::v2;

[[nodiscard]] Segment make_segment(u64 begin, u64 end, u32 depth, u8 level) {
    return Segment{BigInt(begin), BigInt(end), depth, level};
}

[[nodiscard]] MeasureCode digest_error(mapr::ErrCode code) noexcept {
    return code == mapr::ErrCode::Limit ? MeasureCode::Limit : MeasureCode::Invalid;
}

[[nodiscard]] bool hash_update(mapr::Sha256& hash, std::string_view text) noexcept {
    return hash.update(text) == mapr::ErrCode::Ok;
}

[[nodiscard]] bool hash_field(mapr::Sha256& hash, std::string_view field) noexcept {
    return hash_update(hash, field) && hash_update(hash, std::string_view("\0", 1u));
}

[[nodiscard]] std::string hex_digest(const std::array<u8, 32>& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(64u);
    for (const u8 byte : digest) {
        text.push_back(digits[byte >> 4u]);
        text.push_back(digits[byte & 0x0fu]);
    }
    return text;
}

[[nodiscard]] std::string decimal(u64 value) {
    return std::to_string(value);
}

[[nodiscard]] MeasureResult<Ir> large_truncation_term(u64 final_init,
                                                       std::vector<u8>& source) {
    constexpr u64 kPrefixChildren = 52'000u;
    Ir ir;
    std::vector<u32> arguments;
    arguments.reserve(static_cast<std::size_t>(kPrefixChildren + 1u));
    source.clear();
    source.reserve(static_cast<std::size_t>(kPrefixChildren + 1u));

    for (u64 child = 0u; child < kPrefixChildren; ++child) {
        Node lfsr;
        lfsr.kind = Kind::Lfsr;
        lfsr.a = BigInt(1u);
        lfsr.length = BigInt(1u);
        lfsr.lfsr_conn = 1u;
        lfsr.lfsr_init = 1u;
        arguments.push_back(static_cast<u32>(ir.nodes.size()));
        ir.nodes.push_back(std::move(lfsr));
        source.push_back(0x80u);
    }

    Node last_lfsr;
    last_lfsr.kind = Kind::Lfsr;
    last_lfsr.a = BigInt(1u);
    last_lfsr.length = BigInt(1u);
    last_lfsr.lfsr_conn = 1u;
    last_lfsr.lfsr_init = final_init;
    arguments.push_back(static_cast<u32>(ir.nodes.size()));
    ir.nodes.push_back(std::move(last_lfsr));
    source.push_back(0x80u);

    Node root;
    root.kind = Kind::Concat;
    root.args = std::move(arguments);
    root.length = BigInt(static_cast<u64>(source.size()));
    ir.root = static_cast<u32>(ir.nodes.size());
    ir.nodes.push_back(std::move(root));
    ir.total_length = BigInt(static_cast<u64>(source.size()));
    const auto canonical = canon(ir);
    if (!canonical.ok()) return canonical.code() == Code::Limit
                                   ? MeasureCode::Limit
                                   : MeasureCode::Invalid;
    return canonical.value();
}

}  // namespace

std::string sha256_hex(std::span<const marp::v2::u8> bytes) {
    mapr::Sha256 hash;
    if (!bytes.empty()) {
        const auto* data = reinterpret_cast<const char*>(bytes.data());
        if (hash.update(std::string_view(data, bytes.size())) != mapr::ErrCode::Ok) return {};
    }
    const auto digest = hash.finish();
    return digest.ok() ? hex_digest(digest.value()) : std::string{};
}

MeasureResult<Ir> atom_term(std::span<const marp::v2::u8> payload) {
    using namespace marp::v2;
    if (payload.empty() || payload.size() > static_cast<std::size_t>(kAtomMax)) {
        return MeasureCode::Invalid;
    }
    const auto* raw = reinterpret_cast<const char*>(payload.data());
    const auto digest = mapr::Sha256::hash(std::string_view(raw, payload.size()));
    if (!digest.ok()) return digest_error(digest.error());

    auto owner = std::make_shared<std::vector<u8>>(payload.begin(), payload.end());
    Atom atom;
    atom.length = BigInt(static_cast<u64>(owner->size()));
    atom.sha256 = digest.value();
    atom.payload = std::span<const u8>(owner->data(), owner->size());
    atom.owner = owner;

    Ir ir;
    ir.atoms.push_back(std::move(atom));
    Node node;
    node.kind = Kind::Atom;
    node.a = BigInt(0u);
    node.length = ir.atoms.front().length;
    ir.nodes.push_back(std::move(node));
    ir.root = 0u;
    ir.total_length = ir.atoms.front().length;
    const auto canonical = canon(ir);
    if (!canonical.ok()) return canonical.code() == Code::Limit
                                   ? MeasureCode::Limit
                                   : MeasureCode::Invalid;
    return canonical.value();
}

MeasureResult<marp::v2::Ir> zero_term(const marp::v2::BigInt& length) {
    using namespace marp::v2;
    if (length.is_zero()) {
        Ir empty;
        Node node;
        node.kind = Kind::Empty;
        empty.nodes.push_back(std::move(node));
        empty.root = 0u;
        empty.total_length = BigInt::zero();
        const auto canonical = canon(empty);
        if (!canonical.ok()) return canonical.code() == Code::Limit
                                       ? MeasureCode::Limit
                                       : MeasureCode::Invalid;
        return canonical.value();
    }
    Ir ir;
    Node node;
    node.kind = Kind::Zero;
    node.a = length;
    node.length = length;
    ir.nodes.push_back(std::move(node));
    ir.root = 0u;
    ir.total_length = length;
    const auto canonical = canon(ir);
    if (!canonical.ok()) return canonical.code() == Code::Limit
                                   ? MeasureCode::Limit
                                   : MeasureCode::Invalid;
    return canonical.value();
}

MeasureResult<marp::v2::Ir> lfsr_term(const marp::v2::BigInt& length,
                                      marp::v2::u64 connection,
                                      marp::v2::u64 initial_state) {
    using namespace marp::v2;
    Ir ir;
    Node node;
    node.kind = Kind::Lfsr;
    node.a = length;
    node.length = length;
    node.lfsr_conn = connection;
    node.lfsr_init = initial_state;
    ir.nodes.push_back(std::move(node));
    ir.root = 0u;
    ir.total_length = length;
    const auto canonical = canon(ir);
    if (!canonical.ok()) return canonical.code() == Code::Limit
                                   ? MeasureCode::Limit
                                   : MeasureCode::Invalid;
    return canonical.value();
}

MeasureResult<marp::v2::Ir> noncanonical_atom_concat(
    std::span<const marp::v2::u8> payload) {
    using namespace marp::v2;
    if (payload.size() < 2u) return MeasureCode::Invalid;
    auto left = atom_term(payload.first(1u));
    auto right = atom_term(payload.subspan(1u));
    if (!left.ok()) return left.code();
    if (!right.ok()) return right.code();

    Ir ir;
    ir.atoms = left.value().atoms;
    const u32 right_atom_offset = static_cast<u32>(ir.atoms.size());
    ir.atoms.insert(ir.atoms.end(), right.value().atoms.begin(), right.value().atoms.end());
    ir.nodes = left.value().nodes;
    Node right_node = right.value().nodes.front();
    const auto adjusted_atom = right_node.a.add(BigInt(right_atom_offset));
    if (!adjusted_atom.ok()) return digest_error(adjusted_atom.error());
    right_node.a = adjusted_atom.value();
    const u32 right_node_id = static_cast<u32>(ir.nodes.size());
    ir.nodes.push_back(std::move(right_node));

    Node root;
    root.kind = Kind::Concat;
    root.args = {left.value().root, right_node_id};
    root.length = BigInt(static_cast<u64>(payload.size()));
    ir.root = static_cast<u32>(ir.nodes.size());
    ir.nodes.push_back(std::move(root));
    ir.total_length = BigInt(static_cast<u64>(payload.size()));
    return ir;
}

marp::v2::Candidate candidate_for(marp::v2::Segment where,
                                  marp::v2::Ir fragment) {
    marp::v2::Candidate candidate;
    candidate.where = std::move(where);
    candidate.fragment = std::move(fragment);
    candidate.verified = true;
    return candidate;
}

std::vector<SelectCase> make_select_cases() {
    using namespace marp::v2;
    std::vector<SelectCase> cases;

    SelectCase empty;
    empty.id = "empty";
    empty.tree.push_back(make_segment(0u, 0u, 0u, 0u));
    empty.expected_kind = Kind::Empty;
    cases.push_back(std::move(empty));

    SelectCase one_byte;
    one_byte.id = "one-byte";
    one_byte.source = {0xa5u};
    one_byte.tree.push_back(make_segment(0u, 1u, 0u, 0u));
    one_byte.expected_kind = Kind::Atom;
    cases.push_back(std::move(one_byte));

    SelectCase exact_candidate;
    exact_candidate.id = "exact-candidate";
    exact_candidate.source = {0u, 0u, 0u, 0u};
    exact_candidate.tree.push_back(make_segment(0u, 4u, 0u, 0u));
    auto zero = zero_term(BigInt(4u));
    if (zero.ok()) {
        exact_candidate.candidates.items.push_back(
            candidate_for(exact_candidate.tree.front(), std::move(zero.value())));
        exact_candidate.expected_kind = Kind::Zero;
    } else {
        exact_candidate.expected_code = zero.code();
    }
    cases.push_back(std::move(exact_candidate));

    SelectCase unaligned;
    unaligned.id = "unaligned-candidate";
    unaligned.source = {0x11u, 0x22u, 0x33u, 0x44u};
    unaligned.tree.push_back(make_segment(0u, 4u, 0u, 0u));
    auto partial = atom_term(std::span<const u8>(unaligned.source.data() + 1u, 3u));
    if (partial.ok()) {
        unaligned.candidates.items.push_back(candidate_for(
            make_segment(1u, 4u, 0u, 0u), std::move(partial.value())));
        unaligned.expect_no_candidate_admitted = true;
        unaligned.expected_kind = Kind::Atom;
    } else {
        unaligned.expected_code = partial.code();
    }
    cases.push_back(std::move(unaligned));

    SelectCase repeat;
    repeat.id = "concat-repeat";
    repeat.source = {'a', 'b', 'c', 'a', 'b', 'c'};
    repeat.tree = {make_segment(0u, 6u, 0u, 10u),
                   make_segment(0u, 3u, 1u, 9u),
                   make_segment(3u, 6u, 1u, 9u)};
    repeat.expected_kind = Kind::Repeat;
    cases.push_back(std::move(repeat));

    SelectCase same_interval;
    same_interval.id = "same-interval-unary-level";
    same_interval.source = {0u, 0u, 0u, 0u};
    same_interval.tree = {make_segment(0u, 4u, 0u, 10u),
                          make_segment(0u, 4u, 1u, 9u),
                          make_segment(0u, 2u, 2u, 8u),
                          make_segment(2u, 4u, 2u, 8u)};
    auto nested_zero = zero_term(BigInt(4u));
    if (nested_zero.ok()) {
        same_interval.candidates.items.push_back(
            candidate_for(same_interval.tree.front(), std::move(nested_zero.value())));
        same_interval.expected_kind = Kind::Zero;
    } else {
        same_interval.expected_code = nested_zero.code();
    }
    cases.push_back(std::move(same_interval));

    SelectCase corrupt;
    corrupt.id = "corrupted-candidate-aborts";
    corrupt.source = {1u, 2u, 3u};
    corrupt.tree.push_back(make_segment(0u, 3u, 0u, 0u));
    auto wrong_denotation = zero_term(BigInt(3u));
    if (wrong_denotation.ok()) {
        corrupt.candidates.items.push_back(
            candidate_for(corrupt.tree.front(), std::move(wrong_denotation.value())));
        corrupt.expected_code = MeasureCode::Invalid;
    } else {
        corrupt.expected_code = wrong_denotation.code();
    }
    cases.push_back(std::move(corrupt));

    SelectCase wrong_length;
    wrong_length.id = "wrong-length-candidate-aborts";
    wrong_length.source = {0u, 0u, 0u};
    wrong_length.tree.push_back(make_segment(0u, 3u, 0u, 0u));
    auto short_zero = zero_term(BigInt(2u));
    if (short_zero.ok()) {
        wrong_length.candidates.items.push_back(
            candidate_for(wrong_length.tree.front(), std::move(short_zero.value())));
        wrong_length.expected_code = MeasureCode::Invalid;
    } else {
        wrong_length.expected_code = short_zero.code();
    }
    cases.push_back(std::move(wrong_length));

    SelectCase noncanonical;
    noncanonical.id = "noncanonical-candidate-aborts";
    noncanonical.source = {0x10u, 0x20u};
    noncanonical.tree.push_back(make_segment(0u, 2u, 0u, 0u));
    auto split_atoms = noncanonical_atom_concat(noncanonical.source);
    if (split_atoms.ok()) {
        noncanonical.candidates.items.push_back(
            candidate_for(noncanonical.tree.front(), std::move(split_atoms.value())));
        noncanonical.expected_code = MeasureCode::Invalid;
    } else {
        noncanonical.expected_code = split_atoms.code();
    }
    cases.push_back(std::move(noncanonical));

    SelectCase lfsr_forward;
    lfsr_forward.id = "lfsr-tie-forward";
    lfsr_forward.source = {0x80u};
    lfsr_forward.tree.push_back(make_segment(0u, 1u, 0u, 0u));
    auto init_one = lfsr_term(BigInt(1u), 1u, 1u);
    auto init_two_fifty_seven = lfsr_term(BigInt(1u), 1u, 257u);
    if (init_one.ok() && init_two_fifty_seven.ok()) {
        lfsr_forward.candidates.items.push_back(
            candidate_for(lfsr_forward.tree.front(), std::move(init_one.value())));
        lfsr_forward.candidates.items.push_back(
            candidate_for(lfsr_forward.tree.front(), std::move(init_two_fifty_seven.value())));
        lfsr_forward.expected_kind = Kind::Lfsr;
        lfsr_forward.expected_lfsr_init = 1u;
    } else {
        lfsr_forward.expected_code = !init_one.ok() ? init_one.code()
                                                    : init_two_fifty_seven.code();
    }
    cases.push_back(std::move(lfsr_forward));

    SelectCase lfsr_reverse;
    lfsr_reverse.id = "lfsr-tie-reverse";
    lfsr_reverse.source = {0x80u};
    lfsr_reverse.tree.push_back(make_segment(0u, 1u, 0u, 0u));
    auto reverse_257 = lfsr_term(BigInt(1u), 1u, 257u);
    auto reverse_one = lfsr_term(BigInt(1u), 1u, 1u);
    if (reverse_257.ok() && reverse_one.ok()) {
        lfsr_reverse.candidates.items.push_back(
            candidate_for(lfsr_reverse.tree.front(), std::move(reverse_257.value())));
        lfsr_reverse.candidates.items.push_back(
            candidate_for(lfsr_reverse.tree.front(), std::move(reverse_one.value())));
        lfsr_reverse.expected_kind = Kind::Lfsr;
        lfsr_reverse.expected_lfsr_init = 1u;
    } else {
        lfsr_reverse.expected_code = !reverse_257.ok() ? reverse_257.code()
                                                       : reverse_one.code();
    }
    cases.push_back(std::move(lfsr_reverse));

    SelectCase beam;
    beam.id = "beam-width-and-candidate-order";
    beam.source = {0x80u};
    beam.tree.push_back(make_segment(0u, 1u, 0u, 0u));
    bool beam_terms_ok = true;
    for (u64 index = 0u; index < 12u; ++index) {
        const u64 init = 1u + 256u * index;
        auto term = lfsr_term(BigInt(1u), 1u, init);
        if (!term.ok()) {
            beam.expected_code = term.code();
            beam_terms_ok = false;
            break;
        }
        beam.candidates.items.push_back(
            candidate_for(beam.tree.front(), std::move(term.value())));
    }
    if (beam_terms_ok) {
        beam.expected_kind = Kind::Lfsr;
        beam.expected_lfsr_init = 1u;
    }
    cases.push_back(std::move(beam));

    SelectCase invalid_tree;
    invalid_tree.id = "invalid-tree-gap";
    invalid_tree.source = {0u, 1u, 2u, 3u};
    invalid_tree.tree = {make_segment(0u, 4u, 0u, 10u),
                         make_segment(0u, 1u, 1u, 9u),
                         make_segment(2u, 4u, 1u, 9u)};
    invalid_tree.expected_code = MeasureCode::Invalid;
    cases.push_back(std::move(invalid_tree));

    cases.push_back(make_truncation_identity_case());
    return cases;
}

SelectCase make_truncation_identity_case() {
    using namespace marp::v2;
    SelectCase item;
    item.id = "canonical-key-truncation-collision";
    item.tree.push_back(make_segment(0u, 0u, 0u, 6u));
    auto first = large_truncation_term(1u, item.source);
    std::vector<u8> second_source;
    auto second = large_truncation_term(257u, second_source);
    if (!first.ok() || !second.ok() || item.source != second_source) {
        item.expected_code = !first.ok() ? first.code()
                                         : (!second.ok() ? second.code() : MeasureCode::Invalid);
        item.tree.front().end = BigInt(static_cast<u64>(item.source.size()));
        return item;
    }
    item.tree.front().end = BigInt(static_cast<u64>(item.source.size()));
    item.candidates.items.push_back(candidate_for(item.tree.front(), std::move(first.value())));
    item.candidates.items.push_back(candidate_for(item.tree.front(), std::move(second.value())));
    return item;
}

MeasureResult<std::string> ir_fingerprint(const marp::v2::Ir& ir) {
    using namespace marp::v2;
    if (!check_well_formed(ir).ok() || !verify_atom_digests(ir).ok()) {
        return MeasureCode::Invalid;
    }
    std::vector<std::array<u8, 32>> node_hashes(ir.nodes.size());
    for (std::size_t index = 0u; index < ir.nodes.size(); ++index) {
        const Node& node = ir.nodes[index];
        mapr::Sha256 hash;
        const auto field = [&hash](std::string_view value) {
            return hash_field(hash, value);
        };
        const std::string parameter_a =
            node.kind == Kind::Atom ? std::string("atom-content") : node.a.to_decimal();
        if (!field(decimal(static_cast<u8>(node.kind))) ||
            !field(parameter_a) || !field(node.b.to_decimal()) ||
            !field(node.length.to_decimal()) || !field(decimal(node.flags)) ||
            !field(decimal(node.morph)) || !field(decimal(node.morph_k)) ||
            !field(decimal(node.lfsr_conn)) || !field(decimal(node.lfsr_init)) ||
            !field(decimal(node.affine_start)) || !field(decimal(node.affine_step)) ||
            !field(decimal(node.predictor_id)) || !field(decimal(node.predictor_param)) ||
            !field(decimal(static_cast<u64>(node.args.size())))) {
            return MeasureCode::Limit;
        }
        if (node.kind == Kind::Atom) {
            const auto atom_id = node.a.to_u64_checked();
            if (!atom_id.has_value() || *atom_id >= ir.atoms.size()) return MeasureCode::Invalid;
            const Atom& atom = ir.atoms[static_cast<std::size_t>(*atom_id)];
            if (!field(atom.length.to_decimal()) || !field(hex_digest(atom.sha256))) {
                return MeasureCode::Limit;
            }
        }
        for (const u32 child : node.args) {
            if (child >= index) return MeasureCode::Invalid;
            if (!field(hex_digest(node_hashes[child]))) return MeasureCode::Limit;
        }
        const auto digest = hash.finish();
        if (!digest.ok()) return digest_error(digest.error());
        node_hashes[index] = digest.value();
    }
    return hex_digest(node_hashes[ir.root]);
}

}  // namespace e6g
