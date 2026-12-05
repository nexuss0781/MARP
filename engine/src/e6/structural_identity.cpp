#include "structural_identity.hpp"

#include <limits>
#include <new>
#include <utility>

namespace marp::v2::e6_detail {
namespace {
void number(std::string& key, u64 n) {
    for (unsigned shift = 0; shift < 64; shift += 8)
        key.push_back(static_cast<char>(static_cast<u8>(n >> shift)));
}
void integer(std::string& key, const BigInt& n) {
    const auto bytes = n.to_le_bytes();
    number(key, bytes.size());
    for (auto b : bytes) key.push_back(static_cast<char>(b));
}
template <typename T> int cmp(const T& a, const T& b) {
    return a < b ? -1 : b < a ? 1 : 0;
}
}  // namespace

Result<u32> StructuralIdentities::intern(const Ir& ir) try {
    if (ir.root >= ir.nodes.size()) return Code::Invalid;
    std::vector<u32> ids;
    ids.reserve(ir.nodes.size());
    for (std::size_t i = 0; i < ir.nodes.size(); ++i) {
        const auto& node = ir.nodes[i];
        if (static_cast<u8>(node.kind) >= kKindCount) return Code::Invalid;
        Descriptor d;
        d.kind = node.kind;
        for (u32 child : node.args) {
            if (child >= i) return Code::Invalid;
            d.children.push_back(ids[child]);
        }
        switch (node.kind) {
        case Kind::Atom: {
            const auto index = node.a.to_u64_checked();
            if (!index || *index >= ir.atoms.size()) return Code::Invalid;
            const auto& atom = ir.atoms[static_cast<std::size_t>(*index)];
            d.atom_length = atom.length;
            d.atom_digest = atom.sha256;
            break;
        }
        case Kind::Zero: case Kind::Interleave: case Kind::Lfsr: case Kind::Affine:
            d.a = node.a; break;
        case Kind::Repeat: case Kind::Slice:
            d.a = node.a; d.b = node.b; break;
        default: break;
        }
        if (node.kind == Kind::Morph) { d.morph = node.morph; d.morph_k = node.morph_k; }
        if (node.kind == Kind::Lfsr) { d.lfsr_conn = node.lfsr_conn; d.lfsr_init = node.lfsr_init; }
        if (node.kind == Kind::Affine) { d.affine_start = node.affine_start; d.affine_step = node.affine_step; }
        if (node.kind == Kind::Predictor) { d.predictor_id = node.predictor_id; d.predictor_param = node.predictor_param; }
        std::string key;
        key.push_back(static_cast<char>(node.kind));
        number(key, d.children.size());
        for (const auto id : d.children) number(key, id);
        integer(key, d.a); integer(key, d.b);
        number(key, d.morph); number(key, d.predictor_id); number(key, d.morph_k);
        number(key, d.lfsr_conn); number(key, d.lfsr_init);
        number(key, d.affine_start); number(key, d.affine_step); number(key, d.predictor_param);
        integer(key, d.atom_length);
        for (u8 b : d.atom_digest) key.push_back(static_cast<char>(b));
        auto found = interned_.find(key);
        if (found != interned_.end()) { ids.push_back(found->second); continue; }
        if (entries_.size() >= std::numeric_limits<u32>::max()) return Code::Limit;
        const u32 id = static_cast<u32>(entries_.size());
        entries_.push_back(std::move(d));
        // If allocation fails the unused entry is harmless: no ID was exposed.
        interned_.emplace(std::move(key), id);
        ids.push_back(id);
    }
    return ids[ir.root];
} catch (const std::bad_alloc&) { return Code::Limit; }
  catch (...) { return Code::Invalid; }

Result<int> StructuralIdentities::compare(u32 lhs, u32 rhs) const try {
    if (lhs >= entries_.size() || rhs >= entries_.size()) return Code::Invalid;
    struct Frame { u32 lhs, rhs; std::size_t next = 0; };
    std::vector<Frame> stack{{lhs, rhs, 0}};
    // Identical IDs are equal. Memoise compared pairs so shared DAGs do not
    // expand exponentially. Ordering never uses the numeric ID values.
    std::map<std::pair<u32, u32>, int> memo;
    while (!stack.empty()) {
        auto& f = stack.back();
        if (f.lhs == f.rhs) { stack.pop_back(); continue; }
        const auto& a = entries_[f.lhs];
        const auto& b = entries_[f.rhs];
        int result = cmp(static_cast<u8>(a.kind), static_cast<u8>(b.kind));
        if (!result) result = cmp(a.children.size(), b.children.size());
        if (result) return result;
        if (f.next < a.children.size()) {
            const u32 x = a.children[f.next], y = b.children[f.next];
            ++f.next;
            if (x == y) continue;
            const auto found = memo.find({x, y});
            if (found != memo.end()) { if (found->second) return found->second; continue; }
            stack.push_back({x, y, 0});
            continue;
        }
        result = cmp(a.a, b.a);
        if (!result) result = cmp(a.b, b.b);
        if (!result) result = cmp(a.morph, b.morph);
        if (!result) result = cmp(a.predictor_id, b.predictor_id);
        if (!result) result = cmp(a.morph_k, b.morph_k);
        if (!result) result = cmp(a.lfsr_conn, b.lfsr_conn);
        if (!result) result = cmp(a.lfsr_init, b.lfsr_init);
        if (!result) result = cmp(a.affine_start, b.affine_start);
        if (!result) result = cmp(a.affine_step, b.affine_step);
        if (!result) result = cmp(a.predictor_param, b.predictor_param);
        if (!result && a.kind == Kind::Atom) result = cmp(a.atom_length, b.atom_length);
        if (!result && a.kind == Kind::Atom) result = cmp(a.atom_digest, b.atom_digest);
        if (result) return result;
        memo.emplace(std::pair{f.lhs, f.rhs}, 0);
        stack.pop_back();
    }
    return 0;
} catch (const std::bad_alloc&) { return Code::Limit; }
  catch (...) { return Code::Invalid; }

}  // namespace marp::v2::e6_detail
