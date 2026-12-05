// MARP v2 — E6 SELECT — C16 implementation.
//
// This component consumes only frozen E1/E2/E4/E5 APIs and C17 classification.
// E3 size is requested through e6_detail::size_only; the gate transport runs a
// separate worker because E3 and E4 declare incompatible marp::v2::Source ABIs.

#include "mapr/e6/e6_select.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e4/e4_probe.hpp"
#include "mapr/e4/e4_segment.hpp"
#include "mapr/e5/e5_structure.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_classify_detail.hpp"
#include "size_boundary.hpp"

namespace marp::v2 {
namespace {

using Byte = u8;
using RangeKey = std::pair<BigInt, BigInt>;
constexpr u64 kQ24 = u64{1} << 24u;
constexpr u64 kAllU64 = std::numeric_limits<u64>::max();

[[nodiscard]] MeasureCode e2_measure(Code code) noexcept {
    switch (code) {
        case Code::Ok: return MeasureCode::Ok;
        case Code::Limit: return MeasureCode::Limit;
        case Code::Invalid: return MeasureCode::Invalid;
    }
    return MeasureCode::Invalid;
}

[[nodiscard]] MeasureCode e1_measure(mapr::ErrCode code) noexcept {
    return code == mapr::ErrCode::Limit ? MeasureCode::Limit : MeasureCode::Invalid;
}

[[nodiscard]] MeasureResult<BigInt> add_big(const BigInt& left, const BigInt& right) {
    const auto added = left.add(right);
    if (!added.ok()) return e1_measure(added.error());
    return added.value();
}

[[nodiscard]] MeasureResult<BigInt> sub_big(const BigInt& left, const BigInt& right) {
    const auto subtracted = left.sub(right);
    if (!subtracted.ok()) return e1_measure(subtracted.error());
    return subtracted.value();
}

[[nodiscard]] MeasureResult<BigInt> mul_big(const BigInt& left, const BigInt& right) {
    const auto product = left.mul(right);
    if (!product.ok()) return e1_measure(product.error());
    return product.value();
}

[[nodiscard]] MeasureResult<BigInt> ceil_scaled(u64 count, u64 q24_value) {
    const auto product = mul_big(BigInt(count), BigInt(q24_value));
    if (!product.ok()) return product.code();
    const auto divided = product.value().divmod_scalar(static_cast<mapr::Limb>(kQ24));
    if (!divided.ok()) return e1_measure(divided.error());
    BigInt quotient = divided.value().first;
    if (divided.value().second != 0u) {
        const auto rounded = add_big(quotient, BigInt(1u));
        if (!rounded.ok()) return rounded.code();
        quotient = std::move(rounded.value());
    }
    return quotient;
}

[[nodiscard]] MeasureResult<BigInt> raw_bits(u64 bytes) {
    const auto bits = BigInt(bytes).shl(3u);
    if (!bits.ok()) return e1_measure(bits.error());
    return bits.value();
}

[[nodiscard]] u64 entropy_binary_q24(u64 zero_count, u64 one_count) noexcept {
    const u64 total = zero_count + one_count;
    if (total == 0u) return 0u;
    const u64 total_term = total * ilog2_q24(total);
    const u64 zero_term = zero_count == 0u ? 0u : zero_count * ilog2_q24(zero_count);
    const u64 one_term = one_count == 0u ? 0u : one_count * ilog2_q24(one_count);
    return (total_term - zero_term - one_term) / total;
}

[[nodiscard]] u64 token_entropy_q24(std::span<const Byte> payload) {
    const std::size_t token_count = payload.size() / 4u;
    if (token_count == 0u) return 0u;
    std::vector<u32> tokens;
    tokens.reserve(token_count);
    for (std::size_t index = 0u; index < token_count; ++index) {
        const std::size_t at = index * 4u;
        const u32 token = (static_cast<u32>(payload[at]) << 24u) |
                          (static_cast<u32>(payload[at + 1u]) << 16u) |
                          (static_cast<u32>(payload[at + 2u]) << 8u) |
                          static_cast<u32>(payload[at + 3u]);
        tokens.push_back(token);
    }
    std::sort(tokens.begin(), tokens.end());
    const u64 count = static_cast<u64>(token_count);
    u64 token_terms = 0u;
    std::size_t begin = 0u;
    while (begin < tokens.size()) {
        std::size_t end = begin + 1u;
        while (end < tokens.size() && tokens[end] == tokens[begin]) ++end;
        const u64 occurrences = static_cast<u64>(end - begin);
        token_terms += occurrences * ilog2_q24(occurrences);
        begin = end;
    }
    return (count * ilog2_q24(count) - token_terms) / count;
}

struct AtomKey {
    u64 length = 0u;
    std::array<Byte, 32> digest{};

    [[nodiscard]] bool operator<(const AtomKey& other) const noexcept {
        if (length != other.length) return length < other.length;
        return digest < other.digest;
    }
};

struct AtomCost {
    BigInt bits;
    u8 klass = 0u;
    u64 model_bits = 0u;
};

[[nodiscard]] u64 model_bits(u8 klass) noexcept {
    switch (klass) {
        case 0u: return 128u;  // OPAQUE
        case 1u: return 64u;   // SPARSE
        case 2u: return 64u;   // LOW_ENTROPY
        case 3u: return 64u;   // PERIODIC_RESIDUAL
        case 4u: return 128u;  // TEXTUAL
        case 5u: return 64u;   // NUMERIC_PLANE
        case 6u: return 64u;   // CODE_LIKE
        case 7u: return 64u;   // TOKEN_STREAM
        default: return 128u;
    }
}

[[nodiscard]] MeasureResult<AtomCost> make_atom_cost(std::span<const Byte> payload) {
    if (payload.empty()) return MeasureCode::Invalid;
    const auto statistics = e6_classify_detail::statistics(payload);
    const u8 klass = classify_atom(payload);  // one classifier authority
    const u64 length = static_cast<u64>(payload.size());

    std::array<u64, 8> ones{};
    for (const Byte byte : payload) {
        for (u32 bit = 0u; bit < 8u; ++bit) {
            if (((static_cast<u32>(byte) >> bit) & 1u) != 0u) ++ones[bit];
        }
    }
    u64 plane_entropy_q24 = 0u;
    for (const u64 one_count : ones) {
        plane_entropy_q24 += entropy_binary_q24(length - one_count, one_count);
    }

    MeasureResult<BigInt> atom_bits = raw_bits(length);
    switch (klass) {
        case 0u:  // OPAQUE: 8 * N
        case 3u:  // PERIODIC_RESIDUAL: Appendix A's otherwise clause, 8 * N
            break;
        case 1u: {  // SPARSE: min(8*N, 1 + ceil(N*H0))
            const auto entropy_bits = ceil_scaled(length, statistics.h0_q24);
            if (!entropy_bits.ok()) return entropy_bits.code();
            const auto with_flag = add_big(entropy_bits.value(), BigInt(1u));
            if (!with_flag.ok()) return with_flag.code();
            if (with_flag.value().compare(atom_bits.value()) < 0) atom_bits = with_flag;
            break;
        }
        case 2u:  // LOW_ENTROPY: ceil(N*H0)
            atom_bits = ceil_scaled(length, statistics.h0_q24);
            break;
        case 4u:  // TEXTUAL: ceil(N*H1)
            atom_bits = ceil_scaled(length, statistics.h1_q24);
            break;
        case 5u:  // NUMERIC_PLANE: ceil(N*sum(independent binary plane entropies))
            atom_bits = ceil_scaled(length, plane_entropy_q24);
            break;
        case 6u:  // CODE_LIKE: ceil(N*H2)
            atom_bits = ceil_scaled(length, statistics.h2_q24);
            break;
        case 7u: {  // TOKEN_STREAM: token entropy plus literal trailing bytes
            const u64 tokens = length / 4u;
            const u64 tail_bytes = length % 4u;
            const auto token_bits = ceil_scaled(tokens, token_entropy_q24(payload));
            if (!token_bits.ok()) return token_bits.code();
            const auto trailing_bits = raw_bits(tail_bytes);
            if (!trailing_bits.ok()) return trailing_bits.code();
            atom_bits = add_big(token_bits.value(), trailing_bits.value());
            break;
        }
        default:
            return MeasureCode::Invalid;
    }
    if (!atom_bits.ok()) return atom_bits.code();
    return AtomCost{std::move(atom_bits.value()), klass, model_bits(klass)};
}

// -------------------------------------------------------------------------
// Exact E6-local structural identity.
// -------------------------------------------------------------------------

struct Identity;
using IdentityRef = std::shared_ptr<const Identity>;

struct Identity {
    // Compact per-selection interning id. It is used only for identity equality
    // and memo keys; ordering always compares the exact structure below, never
    // this insertion-assigned number.
    u32 canonical_id = 0u;
    Kind kind = Kind::Empty;
    bool atom = false;
    BigInt atom_length;
    std::array<Byte, 32> atom_digest{};
    std::vector<IdentityRef> children;
    BigInt a;
    BigInt b;
    BigInt length;
    u8 morph = 0u;
    u8 morph_k = 0u;
    u64 lfsr_conn = 0u;
    u64 lfsr_init = 0u;
    u8 affine_start = 0u;
    u8 affine_step = 0u;
    u8 predictor_id = 0u;
    u32 predictor_param = 0u;
};

[[nodiscard]] int compare_big(const BigInt& left, const BigInt& right) noexcept {
    return left.compare(right);
}

[[nodiscard]] int compare_identity(const Identity& left, const Identity& right) {
    struct Frame {
        const Identity* left = nullptr;
        const Identity* right = nullptr;
        std::size_t next_child = 0u;
        bool initialized = false;
    };
    std::vector<Frame> stack;
    stack.push_back(Frame{&left, &right, 0u, false});
    while (!stack.empty()) {
        Frame& frame = stack.back();
        const Identity& a = *frame.left;
        const Identity& b = *frame.right;
        if (!frame.initialized) {
            const u8 ak = static_cast<u8>(a.kind);
            const u8 bk = static_cast<u8>(b.kind);
            if (ak != bk) return ak < bk ? -1 : 1;
            const std::size_t a_count = a.atom ? 1u : a.children.size();
            const std::size_t b_count = b.atom ? 1u : b.children.size();
            if (a_count != b_count) return a_count < b_count ? -1 : 1;
            if (a.atom != b.atom) return a.atom ? -1 : 1;
            if (a.atom) {
                const int length_order = compare_big(a.atom_length, b.atom_length);
                if (length_order != 0) return length_order;
                if (a.atom_digest != b.atom_digest) {
                    return a.atom_digest < b.atom_digest ? -1 : 1;
                }
            }
            frame.initialized = true;
        }
        if (!a.atom && frame.next_child < a.children.size()) {
            const std::size_t child = frame.next_child++;
            stack.push_back(Frame{a.children[child].get(), b.children[child].get(), 0u, false});
            continue;
        }
        int order = compare_big(a.a, b.a);
        if (order == 0) order = compare_big(a.b, b.b);
        if (order == 0 && a.morph != b.morph) order = a.morph < b.morph ? -1 : 1;
        if (order == 0 && a.predictor_id != b.predictor_id) {
            order = a.predictor_id < b.predictor_id ? -1 : 1;
        }
        if (order == 0 && a.morph_k != b.morph_k) order = a.morph_k < b.morph_k ? -1 : 1;
        if (order == 0 && a.lfsr_conn != b.lfsr_conn) {
            order = a.lfsr_conn < b.lfsr_conn ? -1 : 1;
        }
        if (order == 0 && a.lfsr_init != b.lfsr_init) {
            order = a.lfsr_init < b.lfsr_init ? -1 : 1;
        }
        if (order == 0 && a.affine_start != b.affine_start) {
            order = a.affine_start < b.affine_start ? -1 : 1;
        }
        if (order == 0 && a.affine_step != b.affine_step) {
            order = a.affine_step < b.affine_step ? -1 : 1;
        }
        if (order == 0 && a.predictor_param != b.predictor_param) {
            order = a.predictor_param < b.predictor_param ? -1 : 1;
        }
        if (order == 0) order = compare_big(a.length, b.length);
        if (order != 0) return order;
        stack.pop_back();
    }
    return 0;
}

struct IdentityLess {
    [[nodiscard]] bool operator()(const Identity& left, const Identity& right) const {
        return compare_identity(left, right) < 0;
    }
};

class IdentityRegistry {
public:
    [[nodiscard]] MeasureResult<std::vector<IdentityRef>> identities(const Ir& ir) {
        if (!check_well_formed(ir).ok() || !verify_atom_digests(ir).ok()) {
            return MeasureCode::Invalid;
        }
        std::vector<IdentityRef> ids(ir.nodes.size());
        for (std::size_t index = 0u; index < ir.nodes.size(); ++index) {
            const Node& node = ir.nodes[index];
            Identity key;
            key.kind = node.kind;
            if (node.kind == Kind::Atom) {
                const auto atom_id = node.a.to_u64_checked();
                if (!atom_id.has_value() || *atom_id >= ir.atoms.size()) {
                    return MeasureCode::Invalid;
                }
                const Atom& atom = ir.atoms[static_cast<std::size_t>(*atom_id)];
                key.atom = true;
                key.atom_length = atom.length;
                key.atom_digest = atom.sha256;
                key.length = atom.length;
            } else {
                key.a = node.a;
                key.b = node.b;
                key.length = node.length;
                key.morph = node.morph;
                key.morph_k = node.morph_k;
                key.lfsr_conn = node.lfsr_conn;
                key.lfsr_init = node.lfsr_init;
                key.affine_start = node.affine_start;
                key.affine_step = node.affine_step;
                key.predictor_id = node.predictor_id;
                key.predictor_param = node.predictor_param;
                key.children.reserve(node.args.size());
                for (const u32 child : node.args) {
                    if (child >= index) return MeasureCode::Invalid;
                    key.children.push_back(ids[child]);
                }
            }
            auto found = interned_.find(key);
            if (found != interned_.end()) {
                ids[index] = found->second;
            } else {
                if (interned_.size() >= static_cast<std::size_t>(kMaxRecordsSpec)) {
                    return MeasureCode::Limit;
                }
                key.canonical_id = static_cast<u32>(interned_.size());
                IdentityRef identity = std::make_shared<const Identity>(key);
                interned_.emplace(std::move(key), identity);
                ids[index] = std::move(identity);
            }
        }
        return ids;
    }

private:
    std::map<Identity, IdentityRef, IdentityLess> interned_;
};

struct TieKey {
    u8 kind = 0u;
    std::size_t argc = 0u;
    std::vector<IdentityRef> children;
    BigInt a;
    BigInt b;
    u8 morph = 0u;
    u8 predictor_id = 0u;
    u8 morph_k = 0u;
    u64 lfsr_conn = 0u;
    u64 lfsr_init = 0u;
    u8 affine_start = 0u;
    u8 affine_step = 0u;
    u32 predictor_param = 0u;
};

[[nodiscard]] MeasureResult<TieKey> make_tie_key(const Ir& ir, u32 node_id,
                                                  const std::vector<IdentityRef>& ids) {
    if (node_id >= ir.nodes.size() || node_id >= ids.size()) return MeasureCode::Invalid;
    const Node& node = ir.nodes[node_id];
    TieKey key;
    key.kind = static_cast<u8>(node.kind);
    key.argc = node.args.size();
    if (node.kind == Kind::Atom) {
        // Atom's E2 `a` is an atom-table index, not a semantic parameter. Its
        // content identity appears in this position instead.
        key.children.push_back(ids[node_id]);
    } else {
        key.children.reserve(node.args.size());
        for (const u32 child : node.args) {
            if (child >= ids.size()) return MeasureCode::Invalid;
            key.children.push_back(ids[child]);
        }
        key.a = node.a;
        key.b = node.b;
        key.morph = node.morph;
        key.predictor_id = node.predictor_id;
        key.morph_k = node.morph_k;
        key.lfsr_conn = node.lfsr_conn;
        key.lfsr_init = node.lfsr_init;
        key.affine_start = node.affine_start;
        key.affine_step = node.affine_step;
        key.predictor_param = node.predictor_param;
    }
    return key;
}

[[nodiscard]] int compare_tie(const TieKey& left, const TieKey& right) {
    if (left.kind != right.kind) return left.kind < right.kind ? -1 : 1;
    if (left.argc != right.argc) return left.argc < right.argc ? -1 : 1;
    const std::size_t shared = std::min(left.children.size(), right.children.size());
    for (std::size_t index = 0u; index < shared; ++index) {
        const int child_order = compare_identity(*left.children[index], *right.children[index]);
        if (child_order != 0) return child_order;
    }
    if (left.children.size() != right.children.size()) {
        return left.children.size() < right.children.size() ? -1 : 1;
    }
    int order = compare_big(left.a, right.a);
    if (order == 0) order = compare_big(left.b, right.b);
    if (order == 0 && left.morph != right.morph) order = left.morph < right.morph ? -1 : 1;
    if (order == 0 && left.predictor_id != right.predictor_id) {
        order = left.predictor_id < right.predictor_id ? -1 : 1;
    }
    if (order == 0 && left.morph_k != right.morph_k) {
        order = left.morph_k < right.morph_k ? -1 : 1;
    }
    if (order == 0 && left.lfsr_conn != right.lfsr_conn) {
        order = left.lfsr_conn < right.lfsr_conn ? -1 : 1;
    }
    if (order == 0 && left.lfsr_init != right.lfsr_init) {
        order = left.lfsr_init < right.lfsr_init ? -1 : 1;
    }
    if (order == 0 && left.affine_start != right.affine_start) {
        order = left.affine_start < right.affine_start ? -1 : 1;
    }
    if (order == 0 && left.affine_step != right.affine_step) {
        order = left.affine_step < right.affine_step ? -1 : 1;
    }
    if (order == 0 && left.predictor_param != right.predictor_param) {
        order = left.predictor_param < right.predictor_param ? -1 : 1;
    }
    // The formal last tuple component is wire bytes. Exact identity makes it
    // unreachable for distinct terms; no E3 encode request is made here.
    return order;
}

struct Alternative {
    Ir ir;
    IdentityRef identity;
    BigInt cost_bits;
    TieKey tie;
};

struct AlternativeLess {
    [[nodiscard]] bool operator()(const Alternative& left,
                                  const Alternative& right) const {
        const int cost_order = compare_big(left.cost_bits, right.cost_bits);
        if (cost_order != 0) return cost_order < 0;
        const int tie_order = compare_tie(left.tie, right.tie);
        if (tie_order != 0) return tie_order < 0;
        // This branch is only a strict-order safeguard. The caller detects a
        // distinct identity tied through every formal field and fails closed.
        return compare_identity(*left.identity, *right.identity) < 0;
    }
};

struct TreeIndex {
    std::vector<std::vector<std::size_t>> children;
    std::vector<std::vector<const Candidate*>> candidates;
};

[[nodiscard]] MeasureResult<TreeIndex> index_tree(const SelectionInput& input,
                                                   const BigInt& source_length,
                                                   u64 candidate_cap) {
    const std::vector<Segment>& tree = input.tree;
    if (tree.empty() || tree.size() > static_cast<std::size_t>(kMaxTreeNodes)) {
        return tree.empty() ? MeasureCode::Invalid : MeasureCode::Limit;
    }
    if (tree.front().depth != 0u || tree.front().begin != BigInt::zero() ||
        tree.front().end != source_length || tree.front().level >= kScaleCount) {
        return MeasureCode::Invalid;
    }
    if (source_length.is_zero() && tree.size() != 1u) return MeasureCode::Invalid;

    TreeIndex index;
    index.children.resize(tree.size());
    index.candidates.resize(tree.size());
    std::vector<std::size_t> path;
    std::vector<std::optional<u8>> level_at_depth(kScaleCount);
    std::size_t deepest = 0u;
    std::map<RangeKey, std::vector<std::size_t>> nodes_by_range;

    for (std::size_t i = 0u; i < tree.size(); ++i) {
        const Segment& node = tree[i];
        if (node.depth >= kScaleCount || node.level >= kScaleCount ||
            node.begin > node.end || node.end > source_length ||
            (source_length != BigInt::zero() && node.begin == node.end)) {
            return MeasureCode::Invalid;
        }
        if (!level_at_depth[node.depth].has_value()) {
            level_at_depth[node.depth] = node.level;
        } else if (*level_at_depth[node.depth] != node.level) {
            return MeasureCode::Invalid;
        }
        deepest = std::max(deepest, static_cast<std::size_t>(node.depth));

        if (i == 0u) {
            if (node.depth != 0u) return MeasureCode::Invalid;
        } else {
            const u32 previous_depth = tree[i - 1u].depth;
            if (node.depth == 0u || node.depth > previous_depth + 1u) {
                return MeasureCode::Invalid;
            }
            while (path.size() > static_cast<std::size_t>(node.depth)) path.pop_back();
            if (path.size() != static_cast<std::size_t>(node.depth)) return MeasureCode::Invalid;
            const std::size_t parent_id = path.back();
            const Segment& parent = tree[parent_id];
            if (node.level >= parent.level || node.begin < parent.begin ||
                node.end > parent.end) {
                return MeasureCode::Invalid;
            }
            const auto& siblings = index.children[parent_id];
            const BigInt expected_begin = siblings.empty() ? parent.begin : tree[siblings.back()].end;
            if (node.begin != expected_begin) return MeasureCode::Invalid;
            index.children[parent_id].push_back(i);
        }
        path.push_back(i);
        nodes_by_range[{node.begin, node.end}].push_back(i);
    }

    for (std::size_t depth = 0u; depth <= deepest; ++depth) {
        if (!level_at_depth[depth].has_value()) return MeasureCode::Invalid;
        if (depth != 0u && *level_at_depth[depth - 1u] <= *level_at_depth[depth]) {
            return MeasureCode::Invalid;
        }
    }
    for (std::size_t i = 0u; i < tree.size(); ++i) {
        const auto& children = index.children[i];
        const bool should_have_children = static_cast<std::size_t>(tree[i].depth) < deepest;
        if (should_have_children != !children.empty()) return MeasureCode::Invalid;
        if (children.empty()) continue;
        BigInt cursor = tree[i].begin;
        for (const std::size_t child : children) {
            if (tree[child].begin != cursor) return MeasureCode::Invalid;
            cursor = tree[child].end;
        }
        if (cursor != tree[i].end) return MeasureCode::Invalid;
    }
    if (source_length.is_zero() &&
        (tree.front().begin != BigInt::zero() || tree.front().end != BigInt::zero() ||
         !index.children.front().empty())) {
        return MeasureCode::Invalid;
    }

    u64 selectable = 0u;
    for (const Candidate& candidate : input.candidates.items) {
        if (candidate.where.begin > candidate.where.end || candidate.where.end > source_length) {
            return MeasureCode::Invalid;
        }
        const auto found = nodes_by_range.find({candidate.where.begin, candidate.where.end});
        if (found == nodes_by_range.end()) continue;  // range-aligned candidates only
        if (selectable == candidate_cap) return MeasureCode::Limit;
        ++selectable;
        if (!candidate.verified) return MeasureCode::Invalid;
        for (const std::size_t node_id : found->second) {
            index.candidates[node_id].push_back(&candidate);
        }
    }
    return index;
}

class CompareSink final : public Sink {
public:
    CompareSink(const Source& source, BigInt begin, BigInt end)
        : source_(source), offset_(std::move(begin)), end_(std::move(end)) {}

    [[nodiscard]] Status write(std::span<const Byte> produced) override {
        std::size_t cursor = 0u;
        while (cursor < produced.size()) {
            const std::size_t count = std::min(buffer_.size(), produced.size() - cursor);
            const BigInt amount(static_cast<u64>(count));
            const auto next = offset_.add(amount);
            if (!next.ok()) {
                failure_ = MeasureCode::Limit;
                return Code::Limit;
            }
            if (next.value().compare(end_) > 0) {
                mismatch_ = true;
                return Code::Invalid;
            }
            const MeasureCode read = source_.read(offset_,
                                                   std::span<Byte>(buffer_.data(), count));
            if (read != MeasureCode::Ok) {
                io_ = true;
                return Code::Invalid;
            }
            if (!std::equal(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(count),
                            produced.begin() + static_cast<std::ptrdiff_t>(cursor))) {
                mismatch_ = true;
                return Code::Invalid;
            }
            offset_ = std::move(next.value());
            cursor += count;
        }
        return {};
    }

    [[nodiscard]] const BigInt& offset() const noexcept { return offset_; }
    [[nodiscard]] bool io() const noexcept { return io_; }
    [[nodiscard]] bool mismatch() const noexcept { return mismatch_; }
    [[nodiscard]] MeasureCode failure() const noexcept { return failure_; }

private:
    const Source& source_;
    BigInt offset_;
    BigInt end_;
    std::array<Byte, kEvalBlock> buffer_{};
    bool io_ = false;
    bool mismatch_ = false;
    MeasureCode failure_ = MeasureCode::Ok;
};

[[nodiscard]] MeasureCode verify_term(const Ir& ir, const Source& source,
                                      const BigInt& begin, const BigInt& end,
                                      const BigInt& expected_length,
                                      bool final_output = false) {
    if (!check_well_formed(ir).ok() || !check_canonical(ir).ok() ||
        !verify_atom_digests(ir).ok()) {
        return MeasureCode::Invalid;
    }
    if (ir.total_length != expected_length) {
        return final_output ? MeasureCode::Mismatch : MeasureCode::Invalid;
    }
    const auto prepared = PreparedEval::prepare(ir);
    if (!prepared.ok()) return e2_measure(prepared.code());
    CompareSink sink(source, begin, end);
    const Status evaluated = prepared.value().eval_stream(sink);
    if (!evaluated.ok()) {
        if (sink.io()) return MeasureCode::Io;
        if (sink.failure() != MeasureCode::Ok) return sink.failure();
        return MeasureCode::Invalid;
    }
    if (sink.mismatch()) return MeasureCode::Invalid;
    if (sink.offset() != end) return final_output ? MeasureCode::Mismatch : MeasureCode::Invalid;
    return MeasureCode::Ok;
}

[[nodiscard]] MeasureResult<Ir> empty_term() {
    Ir ir;
    Node node;
    node.kind = Kind::Empty;
    node.length = BigInt::zero();
    ir.nodes.push_back(std::move(node));
    ir.root = 0u;
    ir.total_length = BigInt::zero();
    return ir;
}

[[nodiscard]] MeasureResult<Ir> make_residual(const Source& source,
                                               const Segment& segment,
                                               u64 atom_budget,
                                               u64& chunks_made) {
    chunks_made = 0u;
    const auto length_result = sub_big(segment.end, segment.begin);
    if (!length_result.ok()) return length_result.code();
    const BigInt length = length_result.value();
    if (length.is_zero()) return empty_term();

    const auto count_div = length.divmod_scalar(static_cast<mapr::Limb>(kAtomMax));
    if (!count_div.ok()) return e1_measure(count_div.error());
    const auto full_chunks = count_div.value().first.to_u64_checked();
    if (!full_chunks.has_value()) return MeasureCode::Limit;
    u64 required = *full_chunks;
    if (count_div.value().second != 0u) {
        if (required == kAllU64) return MeasureCode::Limit;
        ++required;
    }
    if (required > atom_budget) return MeasureCode::Limit;
    if (required > static_cast<u64>(kMaxRecordsSpec)) return MeasureCode::Limit;

    Ir ir;
    ir.atoms.reserve(static_cast<std::size_t>(required));
    ir.nodes.reserve(static_cast<std::size_t>(required) + 1u);
    BigInt offset = segment.begin;
    BigInt remaining = length;
    std::vector<u32> children;
    children.reserve(static_cast<std::size_t>(required));

    while (!remaining.is_zero()) {
        const BigInt max_chunk(kAtomMax);
        const BigInt take_big = remaining.compare(max_chunk) <= 0 ? remaining : max_chunk;
        const auto take_u64 = take_big.to_u64_checked();
        if (!take_u64.has_value() || *take_u64 == 0u || *take_u64 > kAtomMax) {
            return MeasureCode::Limit;
        }
        const std::size_t take = static_cast<std::size_t>(*take_u64);
        auto payload = std::make_shared<std::vector<Byte>>(take);
        const MeasureCode read = source.read(offset, std::span<Byte>(payload->data(), payload->size()));
        if (read != MeasureCode::Ok) return MeasureCode::Io;
        const std::string_view raw(reinterpret_cast<const char*>(payload->data()), payload->size());
        const auto digest = mapr::Sha256::hash(raw);
        if (!digest.ok()) return e1_measure(digest.error());

        Atom atom;
        atom.length = BigInt(*take_u64);
        atom.sha256 = digest.value();
        atom.payload = std::span<const Byte>(payload->data(), payload->size());
        atom.owner = payload;
        ir.atoms.push_back(std::move(atom));

        Node leaf;
        leaf.kind = Kind::Atom;
        leaf.a = BigInt(static_cast<u64>(ir.atoms.size() - 1u));
        leaf.length = BigInt(*take_u64);
        const u32 leaf_id = static_cast<u32>(ir.nodes.size());
        ir.nodes.push_back(std::move(leaf));
        children.push_back(leaf_id);

        const auto next_offset = add_big(offset, take_big);
        if (!next_offset.ok()) return next_offset.code();
        offset = std::move(next_offset.value());
        const auto next_remaining = sub_big(remaining, take_big);
        if (!next_remaining.ok()) return next_remaining.code();
        remaining = std::move(next_remaining.value());
        ++chunks_made;
    }

    if (children.size() == 1u) {
        ir.root = children.front();
    } else {
        Node concat;
        concat.kind = Kind::Concat;
        concat.args = std::move(children);
        concat.length = length;
        ir.root = static_cast<u32>(ir.nodes.size());
        ir.nodes.push_back(std::move(concat));
    }
    ir.total_length = length;
    const auto canonical = canon(ir);
    if (!canonical.ok()) return e2_measure(canonical.code());
    return canonical.value();
}

[[nodiscard]] MeasureResult<Ir> append_terms(const std::vector<const Ir*>& terms,
                                              const BigInt& total_length,
                                              Kind parent_kind,
                                              const BigInt& a,
                                              const BigInt& b) {
    Ir merged;
    std::vector<u32> roots;
    roots.reserve(terms.size());
    for (const Ir* term : terms) {
        if (term == nullptr || term->nodes.size() >
                                   static_cast<std::size_t>(kMaxRecordsSpec) - merged.nodes.size() ||
            term->atoms.size() >
                static_cast<std::size_t>(kMaxRecordsSpec) - merged.atoms.size()) {
            return MeasureCode::Limit;
        }
        const u32 node_offset = static_cast<u32>(merged.nodes.size());
        const u64 atom_offset = static_cast<u64>(merged.atoms.size());
        merged.atoms.insert(merged.atoms.end(), term->atoms.begin(), term->atoms.end());
        for (Node node : term->nodes) {
            if (node.kind == Kind::Atom) {
                const auto adjusted = node.a.add(BigInt(atom_offset));
                if (!adjusted.ok()) return e1_measure(adjusted.error());
                node.a = adjusted.value();
            }
            for (u32& child : node.args) {
                if (child > std::numeric_limits<u32>::max() - node_offset) {
                    return MeasureCode::Limit;
                }
                child += node_offset;
            }
            merged.nodes.push_back(std::move(node));
        }
        if (term->root > std::numeric_limits<u32>::max() - node_offset) {
            return MeasureCode::Limit;
        }
        roots.push_back(node_offset + term->root);
    }

    if (parent_kind == Kind::Concat) {
        if (roots.size() < 2u) return MeasureCode::Invalid;
        Node parent;
        parent.kind = Kind::Concat;
        parent.args = std::move(roots);
        parent.length = total_length;
        merged.root = static_cast<u32>(merged.nodes.size());
        merged.nodes.push_back(std::move(parent));
    } else if (parent_kind == Kind::Repeat) {
        if (roots.size() != 1u) return MeasureCode::Invalid;
        Node parent;
        parent.kind = Kind::Repeat;
        parent.args = {roots.front()};
        parent.a = a;
        parent.b = b;
        parent.length = total_length;
        merged.root = static_cast<u32>(merged.nodes.size());
        merged.nodes.push_back(std::move(parent));
    } else {
        return MeasureCode::Invalid;
    }
    merged.total_length = total_length;
    const auto canonical = canon(merged);
    if (!canonical.ok()) return e2_measure(canonical.code());
    return canonical.value();
}

class CostEngine {
public:
    [[nodiscard]] MeasureResult<BigInt> score(const Ir& ir,
                                               const IdentityRef& identity,
                                               e6_detail::SelectionDiagnostics* diagnostics) {
        const auto cached = costs_.find(identity->canonical_id);
        if (cached != costs_.end()) {
            if (diagnostics != nullptr) ++diagnostics->cost_cache_hits;
            return cached->second;
        }
        const MeasureResult<BigInt> wire_bytes = e6_detail::size_only(ir);
        if (!wire_bytes.ok()) return wire_bytes.code();
        const auto wire_bits = wire_bytes.value().shl(3u);
        if (!wire_bits.ok()) return e1_measure(wire_bits.error());
        BigInt result = wire_bits.value();

        for (const Atom& atom : ir.atoms) {
            const auto length = atom.length.to_u64_checked();
            if (!length.has_value() || *length != atom.payload.size()) return MeasureCode::Invalid;
            const AtomKey key{*length, atom.sha256};
            auto atom_cost = atom_costs_.find(key);
            if (atom_cost == atom_costs_.end()) {
                auto computed = make_atom_cost(atom.payload);
                if (!computed.ok()) return computed.code();
                atom_cost = atom_costs_.emplace(key, std::move(computed.value())).first;
            } else if (diagnostics != nullptr) {
                ++diagnostics->cost_cache_hits;
            }
            const auto modelled = add_big(atom_cost->second.bits,
                                          BigInt(atom_cost->second.model_bits));
            if (!modelled.ok()) return modelled.code();
            const auto updated = add_big(result, modelled.value());
            if (!updated.ok()) return updated.code();
            result = updated.value();
        }
        costs_.emplace(identity->canonical_id, result);
        return result;
    }

private:
    std::map<u32, BigInt> costs_;
    std::map<AtomKey, AtomCost> atom_costs_;
};

struct AlternativeBuilder {
    IdentityRegistry identities;
    CostEngine costs;
    e6_detail::SelectionDiagnostics* diagnostics = nullptr;

    [[nodiscard]] MeasureCode add(std::vector<Alternative>& alternatives,
                                  Ir term, const Source& source,
                                  const Segment& segment,
                                  const BigInt& expected_length) {
        const MeasureCode verified = verify_term(term, source, segment.begin,
                                                 segment.end, expected_length);
        if (verified != MeasureCode::Ok) return verified;
        const auto ids = identities.identities(term);
        if (!ids.ok()) return ids.code();
        const IdentityRef identity = ids.value()[term.root];
        for (const Alternative& present : alternatives) {
            if (present.identity->canonical_id == identity->canonical_id) return MeasureCode::Ok;
        }
        const auto cost = costs.score(term, identity, diagnostics);
        if (!cost.ok()) return cost.code();
        const auto tie = make_tie_key(term, term.root, ids.value());
        if (!tie.ok()) return tie.code();
        alternatives.push_back(Alternative{std::move(term), identity,
                                           cost.value(), tie.value()});
        if (diagnostics != nullptr) ++diagnostics->alternatives_admitted;
        return MeasureCode::Ok;
    }

    [[nodiscard]] MeasureResult<std::vector<Alternative>> finish(
        std::vector<Alternative> alternatives, u64 width) {
        if (alternatives.empty()) return MeasureCode::Limit;
        std::sort(alternatives.begin(), alternatives.end(), AlternativeLess{});
        for (std::size_t i = 1u; i < alternatives.size(); ++i) {
            const Alternative& left = alternatives[i - 1u];
            const Alternative& right = alternatives[i];
            if (left.cost_bits == right.cost_bits && compare_tie(left.tie, right.tie) == 0 &&
                left.identity->canonical_id != right.identity->canonical_id) {
                if (diagnostics != nullptr) diagnostics->unresolved_tie = true;
                return MeasureCode::Invalid;  // do not fabricate the wire-byte winner
            }
        }
        if (alternatives.size() > static_cast<std::size_t>(width)) {
            const std::size_t removed = alternatives.size() - static_cast<std::size_t>(width);
            if (diagnostics != nullptr) {
                diagnostics->alternatives_pruned += static_cast<u64>(removed);
            }
            alternatives.resize(static_cast<std::size_t>(width));
        }
        if (diagnostics != nullptr) {
            diagnostics->max_beam_size = std::max(
                diagnostics->max_beam_size, static_cast<u64>(alternatives.size()));
        }
        return alternatives;
    }
};

[[nodiscard]] MeasureCode validate_candidate_fragment(const Candidate& candidate,
                                                       const BigInt& length) {
    if (!candidate.verified || !check_well_formed(candidate.fragment).ok() ||
        !check_canonical(candidate.fragment).ok() ||
        !verify_atom_digests(candidate.fragment).ok() ||
        candidate.fragment.total_length != length) {
        return MeasureCode::Invalid;
    }
    return MeasureCode::Ok;
}

[[nodiscard]] bool append_same_parameter_shape(const BigInt& total_length,
                                               const BigInt& child_length,
                                               std::size_t child_count) {
    if (child_length.is_zero() || child_count < 2u) return false;
    const auto divided = total_length.divmod(child_length);
    if (!divided.ok()) return false;
    return divided.value().second.is_zero() &&
           divided.value().first == BigInt(static_cast<u64>(child_count));
}

[[nodiscard]] bool identical_children(const std::vector<std::size_t>& child_ids,
                                      const std::vector<std::size_t>& choice,
                                      const std::vector<std::vector<Alternative>>& beams) {
    if (child_ids.size() < 2u) return false;
    const Alternative& first = beams[child_ids.front()][choice.front()];
    for (std::size_t i = 1u; i < child_ids.size(); ++i) {
        const Alternative& other = beams[child_ids[i]][choice[i]];
        if (first.identity->canonical_id != other.identity->canonical_id) return false;
    }
    return true;
}

[[nodiscard]] bool structure_unchanged(const Ir& before, const Ir& after) {
    if (before.root != after.root || before.total_length != after.total_length ||
        before.nodes.size() != after.nodes.size() || before.atoms.size() != after.atoms.size()) {
        return false;
    }
    for (std::size_t i = 0u; i < before.nodes.size(); ++i) {
        const Node& left = before.nodes[i];
        const Node& right = after.nodes[i];
        if (left.kind != right.kind || left.flags != right.flags || left.args != right.args ||
            left.a != right.a || left.b != right.b || left.length != right.length ||
            left.morph != right.morph || left.morph_k != right.morph_k ||
            left.lfsr_conn != right.lfsr_conn || left.lfsr_init != right.lfsr_init ||
            left.affine_start != right.affine_start || left.affine_step != right.affine_step ||
            left.predictor_id != right.predictor_id ||
            left.predictor_param != right.predictor_param) {
            return false;
        }
    }
    for (std::size_t i = 0u; i < before.atoms.size(); ++i) {
        const Atom& left = before.atoms[i];
        const Atom& right = after.atoms[i];
        if (left.flags != right.flags || left.length != right.length ||
            left.sha256 != right.sha256 || left.payload.size() != right.payload.size()) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] MeasureResult<Ir> select_impl(const SelectionInput& input,
                                             e6_detail::SelectionDiagnostics* diagnostics,
                                             const e6_detail::SelectionTestLimits* test_limits) {
    if (diagnostics != nullptr) *diagnostics = e6_detail::SelectionDiagnostics{};
    if (!effort_in_domain(static_cast<u32>(input.policy.effort))) return MeasureCode::Invalid;
    if (input.source == nullptr) return MeasureCode::Io;

    const MeasureResult<TreeIndex> tree_index =
        index_tree(input, input.provenance.length,
                   budget_for_effort(input.policy.effort).candidates);
    if (!tree_index.ok()) return tree_index.code();

    if (input.source->size() != input.provenance.length) return MeasureCode::Mismatch;
    const MeasureStatus provenance_ok = provenance_matches(
        const_cast<Source&>(*input.source), input.provenance, input.policy);
    if (!provenance_ok.ok()) return provenance_ok.code();

    const Budget effort_budget = budget_for_effort(input.policy.effort);
    const u64 beam_width = 1u + static_cast<u64>(input.policy.effort);
    u64 atom_budget = effort_budget.candidates;
    u64 combination_budget = effort_budget.candidates;
    if (test_limits != nullptr && test_limits->override_atom_budget) {
        atom_budget = test_limits->atom_budget;
    }
    if (test_limits != nullptr && test_limits->override_combination_budget) {
        combination_budget = test_limits->combination_budget;
    }
    if (diagnostics != nullptr) diagnostics->beam_width = beam_width;

    const std::vector<Segment>& tree = input.tree;
    const TreeIndex& indexed = tree_index.value();
    std::vector<std::vector<Alternative>> beams(tree.size());
    std::map<RangeKey, Ir> residuals;
    u64 atom_chunks_used = 0u;
    AlternativeBuilder builder;
    builder.diagnostics = diagnostics;

    for (std::size_t reverse = tree.size(); reverse > 0u; --reverse) {
        const std::size_t node_id = reverse - 1u;
        const Segment& segment = tree[node_id];
        const auto node_length_result = sub_big(segment.end, segment.begin);
        if (!node_length_result.ok()) return node_length_result.code();
        const BigInt node_length = node_length_result.value();
        std::vector<Alternative> alternatives;

        // Candidate alternatives are always re-verified, even if their
        // structural identity will later collapse with another alternative.
        for (const Candidate* candidate : indexed.candidates[node_id]) {
            if (diagnostics != nullptr) ++diagnostics->candidates_seen;
            const MeasureCode candidate_ok = validate_candidate_fragment(*candidate, node_length);
            if (candidate_ok != MeasureCode::Ok) return candidate_ok;
            const auto canonical = canon(candidate->fragment);
            if (!canonical.ok()) return e2_measure(canonical.code());
            const MeasureCode admitted = builder.add(alternatives, canonical.value(),
                                                     *input.source, segment, node_length);
            if (admitted != MeasureCode::Ok) return admitted;
        }

        // Atom alternative. If its atom budget is exhausted, keep any
        // candidate/concat alternatives already found; Limit applies only when
        // the node has no remaining alternative.
        const RangeKey range{segment.begin, segment.end};
        auto residual = residuals.find(range);
        if (residual == residuals.end()) {
            const u64 remaining_budget = atom_chunks_used >= atom_budget
                                             ? 0u
                                             : atom_budget - atom_chunks_used;
            u64 chunks = 0u;
            auto built = make_residual(*input.source, segment, remaining_budget, chunks);
            if (built.ok()) {
                atom_chunks_used += chunks;
                if (diagnostics != nullptr) diagnostics->atom_chunks_used = atom_chunks_used;
                residual = residuals.emplace(range, std::move(built.value())).first;
            } else if (built.code() != MeasureCode::Limit) {
                return built.code();
            }
        }
        if (residual != residuals.end()) {
            const MeasureCode admitted = builder.add(alternatives, residual->second,
                                                     *input.source, segment, node_length);
            if (admitted != MeasureCode::Ok) return admitted;
        }

        const std::vector<std::size_t>& children = indexed.children[node_id];
        if (children.size() == 1u && !beams[children.front()].empty()) {
            // Unary same-interval edges are real E4 levels, not an empty
            // composition. Propagate each child alternative through the
            // parent and re-verify it against this exact node range.
            for (const Alternative& child : beams[children.front()]) {
                const MeasureCode admitted = builder.add(alternatives, child.ir,
                                                         *input.source, segment, node_length);
                if (admitted != MeasureCode::Ok) return admitted;
            }
        } else if (children.size() > 1u) {
            bool child_beam_empty = false;
            for (const std::size_t child : children) {
                if (beams[child].empty()) child_beam_empty = true;
            }

            if (!child_beam_empty) {
            u64 product = 1u;
            bool exceeds_budget = false;
            for (const std::size_t child : children) {
                const u64 width = static_cast<u64>(beams[child].size());
                if (width == 0u || product > combination_budget / width) {
                    exceeds_budget = true;
                    break;
                }
                product *= width;
            }
            u64 combinations = product;
            if (exceeds_budget || product > combination_budget) {
                exceeds_budget = true;
                combinations = combination_budget;
            }
            if (diagnostics != nullptr && exceeds_budget) {
                diagnostics->combination_budget_exhausted = true;
            }

            std::vector<std::size_t> choice(children.size(), 0u);
            for (u64 combination = 0u; combination < combinations; ++combination) {
                std::vector<const Ir*> selected_terms;
                selected_terms.reserve(children.size());
                BigInt assembled_length = BigInt::zero();
                for (std::size_t child_position = 0u;
                     child_position < children.size(); ++child_position) {
                    const Alternative& selected = beams[children[child_position]][choice[child_position]];
                    selected_terms.push_back(&selected.ir);
                    const auto next_length = add_big(assembled_length, selected.ir.total_length);
                    if (!next_length.ok()) return next_length.code();
                    assembled_length = next_length.value();
                }
                if (assembled_length != node_length) return MeasureCode::Invalid;

                if (children.size() >= 2u) {
                    auto concat = append_terms(selected_terms, node_length, Kind::Concat,
                                               BigInt::zero(), BigInt::zero());
                    if (!concat.ok()) return concat.code();
                    const MeasureCode admitted = builder.add(alternatives,
                                                             std::move(concat.value()),
                                                             *input.source, segment, node_length);
                    if (admitted != MeasureCode::Ok) return admitted;
                }

                if (identical_children(children, choice, beams)) {
                    const Alternative& first = beams[children.front()][choice.front()];
                    if (append_same_parameter_shape(node_length, first.ir.total_length,
                                                    children.size())) {
                        const std::vector<const Ir*> repeat_child{&first.ir};
                        auto repeat = append_terms(repeat_child, node_length, Kind::Repeat,
                                                   BigInt(static_cast<u64>(children.size())),
                                                   BigInt::zero());
                        if (!repeat.ok()) return repeat.code();
                        const MeasureCode admitted = builder.add(alternatives,
                                                                 std::move(repeat.value()),
                                                                 *input.source, segment, node_length);
                        if (admitted != MeasureCode::Ok) return admitted;
                    }
                }

                for (std::size_t position = children.size(); position > 0u; --position) {
                    const std::size_t digit = position - 1u;
                    ++choice[digit];
                    if (choice[digit] < beams[children[digit]].size()) break;
                    choice[digit] = 0u;
                }
            }
            }
        }

        auto kept = builder.finish(std::move(alternatives), beam_width);
        if (!kept.ok()) return kept.code();
        beams[node_id] = std::move(kept.value());
        for (const std::size_t child : children) {
            std::vector<Alternative>().swap(beams[child]);
        }
    }

    if (beams.empty() || beams.front().empty()) return MeasureCode::Limit;
    const Alternative& selected = beams.front().front();
    const auto canonical = canon(selected.ir);
    if (!canonical.ok()) return e2_measure(canonical.code());
    const BigInt root_length = input.provenance.length;
    const MeasureCode final_check = verify_term(canonical.value(), *input.source,
                                                BigInt::zero(), root_length,
                                                root_length, true);
    if (final_check != MeasureCode::Ok) return final_check;

    Ir result = canonical.value();
    const Ir before_classification = result;
    for (Atom& atom : result.atoms) atom.klass = classify_atom(atom.payload);
    if (!structure_unchanged(before_classification, result) ||
        !verify_atom_digests(result).ok() || !check_canonical(result).ok()) {
        return MeasureCode::Invalid;
    }
    return result;
}

}  // namespace

MeasureResult<Ir> e6_detail::select_checked_with_diagnostics(
    const SelectionInput& input, SelectionDiagnostics* diagnostics,
    const SelectionTestLimits* test_limits) {
    try {
        return select_impl(input, diagnostics, test_limits);
    } catch (const std::bad_alloc&) {
        return MeasureCode::Limit;
    } catch (...) {
        return MeasureCode::Io;
    }
}

MeasureResult<Ir> select_checked(const SelectionInput& input) {
    return e6_detail::select_checked_with_diagnostics(input, nullptr, nullptr);
}

Result<Ir> select(const SelectionInput& input) {
    const MeasureResult<Ir> selected = select_checked(input);
    if (selected.ok()) return std::move(selected.value());
    return selected.code() == MeasureCode::Limit ? Code::Limit : Code::Invalid;
}

MeasureResult<BigInt> estimate_bits_checked(const Ir& ir) {
    try {
        if (!check_well_formed(ir).ok() || !check_canonical(ir).ok() ||
            !verify_atom_digests(ir).ok()) {
            return MeasureCode::Invalid;
        }
        IdentityRegistry identities;
        const auto ids = identities.identities(ir);
        if (!ids.ok()) return ids.code();
        CostEngine costs;
        return costs.score(ir, ids.value()[ir.root], nullptr);
    } catch (const std::bad_alloc&) {
        return MeasureCode::Limit;
    } catch (...) {
        return MeasureCode::Io;
    }
}

BigInt estimate_bits(const Ir& ir) {
    const MeasureResult<BigInt> result = estimate_bits_checked(ir);
    return result.ok() ? std::move(result.value()) : BigInt::zero();
}

}  // namespace marp::v2
