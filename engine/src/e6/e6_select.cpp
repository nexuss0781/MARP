#include "mapr/e6/e6_select.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <new>
#include <numeric>
#include <tuple>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "size_boundary.hpp"

namespace marp::v2 {
namespace {

using Range = std::pair<BigInt, BigInt>;
using Measure = MeasureCode;

struct ExactSink final : Sink {
    ExactSink(const Source& input, BigInt at) : source(input), offset(std::move(at)) {}
    Status write(std::span<const u8> bytes) override {
        for (std::size_t pos = 0; pos < bytes.size();) {
            const auto n = std::min(buffer.size(), bytes.size() - pos);
            if (source.read(offset, {buffer.data(), n}) != Measure::Ok) {
                io = true;
                return Code::Invalid;
            }
            if (!std::equal(buffer.begin(), buffer.begin() + n, bytes.begin() + pos)) return Code::Invalid;
            offset = offset.add(BigInt(n)).value();
            pos += n;
        }
        return {};
    }
    const Source& source;
    BigInt offset;
    bool io = false;
    std::array<u8, kEvalBlock> buffer{};
};

Measure verify(const Ir& ir, const Source& source, const Range& range) {
    if (!check_well_formed(ir).ok() || !check_canonical(ir).ok() || !verify_atom_digests(ir).ok()
        || ir.total_length != range.second.sub(range.first).value()) return Measure::Invalid;
    auto eval = PreparedEval::prepare(ir);
    if (!eval.ok()) return eval.code() == Code::Limit ? Measure::Limit : Measure::Invalid;
    ExactSink sink(source, range.first);
    if (!eval.value().eval_stream(sink).ok()) return sink.io ? Measure::Io : Measure::Invalid;
    return sink.offset == range.second ? Measure::Ok : Measure::Invalid;
}

void append(Ir& dest, const Ir& ir, std::vector<u32>& args) {
    const auto nodes = static_cast<u32>(dest.nodes.size());
    const auto atoms = static_cast<u64>(dest.atoms.size());
    dest.atoms.insert(dest.atoms.end(), ir.atoms.begin(), ir.atoms.end());
    for (Node node : ir.nodes) {
        if (node.kind == Kind::Atom) node.a = node.a.add(BigInt(atoms)).value();
        for (auto& id : node.args) id += nodes;
        dest.nodes.push_back(std::move(node));
    }
    args.push_back(nodes + ir.root);
}

Ir parent(Ir ir, Kind kind, std::vector<u32> args, const BigInt& length, u64 count = 0) {
    if (kind == Kind::Concat && args.size() == 1) return ir;
    Node n;
    n.kind = kind;
    n.args = std::move(args);
    n.a = BigInt(count);
    n.length = length;
    ir.root = static_cast<u32>(ir.nodes.size());
    ir.total_length = length;
    ir.nodes.push_back(std::move(n));
    return ir;
}

MeasureResult<Ir> residual(const Source& src, const Range& range) {
    Ir ir;
    std::vector<u32> args;
    auto offset = range.first.to_u64_checked().value();
    const auto end = range.second.to_u64_checked().value();
    for (; offset < end;) {
        auto store = std::make_shared<std::vector<u8>>(std::min(kAtomMax, end - offset));
        if (src.read(BigInt(offset), *store) != Measure::Ok) return Measure::Io;
        const auto len = store->size();
        const auto sha = mapr::Sha256::hash({reinterpret_cast<const char*>(store->data()), len});
        if (!sha.ok()) return Measure::Limit;
        Node n;
        n.kind = Kind::Atom;
        n.a = BigInt(ir.atoms.size());
        n.length = BigInt(len);
        ir.atoms.push_back({0, 0, n.length, sha.value(), *store, store});
        args.push_back(static_cast<u32>(ir.nodes.size()));
        ir.nodes.push_back(std::move(n));
        offset += len;
    }
    const auto length = range.second.sub(range.first).value();
    if (args.size() == 1) {
        ir.total_length = length;
        return ir;
    }
    const auto kind = args.empty() ? Kind::Empty : Kind::Concat;
    return parent(std::move(ir), kind, std::move(args), length);
}

struct Alternative {
    Ir ir;
    BigInt cost;
};

int compare(const Alternative& l, const Alternative& r) {
    const auto& a = l.ir.nodes[l.ir.root];
    const auto& b = r.ir.nodes[r.ir.root];
    const std::tuple<const BigInt&, Kind, std::size_t, const std::vector<u32>&, const BigInt&, const BigInt&, u8, u8> prefix_a(l.cost, a.kind, a.args.size(), a.args,
                                    a.a, a.b, a.morph, a.predictor_id);
    const std::tuple<const BigInt&, Kind, std::size_t, const std::vector<u32>&, const BigInt&, const BigInt&, u8, u8> prefix_b(r.cost, b.kind, b.args.size(), b.args,
                                    b.a, b.b, b.morph, b.predictor_id);
    return prefix_a < prefix_b ? -1 : prefix_b < prefix_a ? 1 : 0;
}

using Beam = std::vector<Alternative>;
struct Ranked {
    std::size_t keep = 0;
    std::map<std::string, BigInt> costs;
    std::map<std::pair<std::array<u8, 32>, u64>, u64> atoms;

    MeasureResult<BigInt> score(const Ir& ir) {
        auto wire = e6_detail::size_only(ir);
        if (!wire.ok()) return wire.code();
        auto sum = wire.value().shl(3);
        if (!sum.ok()) return Measure::Limit;
        for (const auto& atom : ir.atoms) {
            const auto key = std::pair(atom.sha256, static_cast<u64>(atom.payload.size()));
            auto [it, inserted] = atoms.try_emplace(key, 0);
            if (inserted) it->second = e6_detail::atom_estimate(atom.payload);
            sum = sum.value().add(BigInt(it->second));
            if (!sum.ok()) return Measure::Limit;
        }
        return std::move(sum).value();
    }

    Measure admit(Beam& beam, Ir input, const Source& source, const Range& range, bool canonical) {
        if (!canonical) {
            auto normal = canon(input);
            if (!normal.ok()) return normal.code() == Code::Limit ? Measure::Limit : Measure::Invalid;
            input = std::move(normal).value();
        }
        const auto status = verify(input, source, range);
        if (status != Measure::Ok) return status;
        auto key = canonical_key(input, input.root);
        if (std::any_of(beam.begin(), beam.end(), [&key](const auto& choice) {
                return key == canonical_key(choice.ir, choice.ir.root);
            })) return Measure::Ok;
        auto cost = costs.find(key);
        if (cost == costs.end()) {
            auto bits = score(input);
            if (!bits.ok()) return bits.code();
            cost = costs.emplace(std::move(key), std::move(bits).value()).first;
        }
        Alternative choice{std::move(input), cost->second};
        const auto at = std::upper_bound(beam.begin(), beam.end(), choice,
            [](const auto& a, const auto& b) { return compare(a, b) < 0; });
        if (beam.size() < keep || at != beam.end()) {
            beam.insert(at, std::move(choice));
            if (beam.size() > keep) beam.pop_back();
        }
        return Measure::Ok;
    }
};

struct Tree {
    explicit Tree(std::size_t n = 0) : children(n), candidates(n) {}
    std::vector<std::vector<std::size_t>> children;
    std::vector<std::vector<const Candidate*>> candidates;
};

MeasureResult<Tree> index_tree(const SelectionInput& input) {
    const auto& tree = input.tree;
    if (tree.empty() || tree.front().depth != 0 || !tree.front().begin.is_zero()
        || tree.front().end != input.provenance.length) return Measure::Invalid;
    Tree index(tree.size());
    std::vector<std::size_t> stack;
    // Unary E4 chains can repeat the exact interval at several levels. A
    // candidate belongs to each of those nodes, not to an arbitrary level.
    std::map<Range, std::vector<std::size_t>> by_range;
    for (std::size_t i = 0; i < tree.size(); ++i) {
        const auto& n = tree[i];
        if (n.begin > n.end || (i != 0 && n.begin == n.end) || n.depth > stack.size()) return Measure::Invalid;
        stack.resize(n.depth);
        if (i != 0) {
            if (stack.empty()) return Measure::Invalid;
            const auto p = stack.back();
            const auto& kids = index.children[p];
            if (n.level >= tree[p].level || n.end > tree[p].end
                || n.begin != (kids.empty() ? tree[p].begin : tree[kids.back()].end)) return Measure::Invalid;
            index.children[p].push_back(i);
        }
        stack.push_back(i);
        by_range[{n.begin, n.end}].push_back(i);
    }
    for (std::size_t i = 0; i < tree.size(); ++i) {
        const auto& kids = index.children[i];
        if (!kids.empty() && tree[kids.back()].end != tree[i].end) return Measure::Invalid;
    }
    for (const auto& candidate : input.candidates.items) {
        const auto found = by_range.find({candidate.where.begin, candidate.where.end});
        if (found != by_range.end()) for (auto i : found->second) index.candidates[i].push_back(&candidate);
    }
    return index;
}

}  // namespace

MeasureResult<BigInt> estimate_bits_checked(const Ir& ir) try {
    if (!check_canonical(ir).ok() || !verify_atom_digests(ir).ok()) return Measure::Invalid;
    return Ranked{}.score(ir);
} catch (const std::bad_alloc&) {
    return Measure::Limit;
} catch (...) {
    return Measure::Io;
}

BigInt estimate_bits(const Ir& ir) {
    auto result = estimate_bits_checked(ir);
    return result.ok() ? std::move(result).value() : BigInt{};
}

MeasureResult<Ir> select_checked(const SelectionInput& input, const RunOptions& options) try {
    if (options.blocked_reason) *options.blocked_reason = RunBlock::None;
    if (!input.source || !effort_in_domain(input.policy.effort)) return Measure::Invalid;
    if (input.source->size() != input.provenance.length) return Measure::Mismatch;
    const auto size = input.provenance.length.to_u64_checked();
    // Frozen canon owns heap copies of its atom payloads. Until it supports
    // externally owned spill, decline runs outside this conservative envelope.
    if (!size || *size > options.memory_cap / 32 || input.tree.size() > options.memory_cap / 1024) {
        if (options.blocked_reason) *options.blocked_reason = RunBlock::InputEnvelope;
        return Measure::Limit;
    }
    const auto indexed = index_tree(input);
    if (!indexed.ok()) return indexed.code();
    const auto& tree = indexed.value();
    const auto& src = *input.source;
    std::vector<Beam> beams(input.tree.size());
    Ranked ranked;
    const std::size_t width = 1 + input.policy.effort;
    ranked.keep = width + 1;

    for (std::size_t i = input.tree.size(); i-- > 0;) {
        const auto& s = input.tree[i];
        const Range range{s.begin, s.end};
        const auto len = s.end.sub(s.begin).value();
        auto& beam = beams[i];
        for (const auto* c : tree.candidates[i]) {
            if (!c->verified) return Measure::Invalid;
            const auto status = ranked.admit(beam, c->fragment, src, range, true);
            if (status != Measure::Ok) return status;
        }
        auto atom = residual(src, range);
        if (!atom.ok()) return atom.code();
        auto status = ranked.admit(beam, std::move(atom).value(), src, range, false);
        if (status != Measure::Ok) return status;
        const auto& kids = tree.children[i];
        if (!kids.empty()) {
            std::vector<std::size_t> at(kids.size());
            u64 combinations = 1;
            for (const auto child : kids) {
                constexpr u64 combination_cap = 4096;
                if (combinations > combination_cap / beams[child].size()) {
                    if (options.blocked_reason) *options.blocked_reason = RunBlock::BeamCombinations;
                    return Measure::Limit;
                }
                combinations *= beams[child].size();
            }
            for (u64 j = 0; j < combinations; ++j) {
                Ir merged;
                std::vector<u32> args;
                const auto& first = beams[kids[0]][at[0]].ir;
                const auto key = canonical_key(first, first.root);
                bool repeat = kids.size() >= 2;
                for (std::size_t k = 0; k < kids.size(); ++k) {
                    const auto& t = beams[kids[k]][at[k]].ir;
                    append(merged, t, args);
                    repeat &= canonical_key(t, t.root) == key && t.total_length == first.total_length;
                }
                if (args.size() == 1) merged.total_length = len;
                status = ranked.admit(beam, parent(std::move(merged), Kind::Concat, std::move(args), len),
                                      src, range, false);
                if (status != Measure::Ok) return status;
                if (repeat) {
                    status = ranked.admit(beam, parent(first, Kind::Repeat, {first.root}, len, kids.size()),
                                          src, range, false);
                    if (status != Measure::Ok) return status;
                }
                for (std::size_t k = 0; k < kids.size(); ++k) {
                    if (++at[k] < beams[kids[k]].size()) break;
                    at[k] = 0;
                }
            }
            for (const auto child : kids) Beam{}.swap(beams[child]);
        }
        // Never substitute canonical_key or insertion order for wire bytes.
        // A tie can affect the beam iff at least one of its members survives.
        for (std::size_t j = 1; j < beam.size() && j <= width; ++j) {
            if (compare(beam[j - 1], beam[j]) == 0) {
                if (options.blocked_reason) *options.blocked_reason = RunBlock::WireTie;
                return Measure::Limit;
            }
        }
        if (beam.size() > width) beam.resize(width);
    }
    auto final = canon(beams.front().front().ir);
    if (!final.ok()) return final.code() == Code::Limit ? Measure::Limit : Measure::Invalid;
    const auto status = verify(final.value(), src, {BigInt{}, input.provenance.length});
    if (status != Measure::Ok) return status;
    for (auto& atom : final.value().atoms) atom.klass = classify_atom(atom.payload);
    if (!check_canonical(final.value()).ok()) return Measure::Invalid;
    return std::move(final).value();
} catch (const std::bad_alloc&) {
    return Measure::Limit;
} catch (...) {
    return Measure::Io;
}

Result<Ir> select(const SelectionInput& input) {
    auto checked = select_checked(input);
    if (checked.ok()) return std::move(checked).value();
    return checked.code() == Measure::Limit ? Code::Limit : Code::Invalid;
}
}  // namespace marp::v2
