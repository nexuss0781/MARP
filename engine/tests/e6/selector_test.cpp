#include <array>
#include <iostream>

#include "mapr/e2/e2_canon.hpp"
#include "mapr/e6/e6_select.hpp"
#include "process_transport.hpp"

namespace {
using namespace marp::v2;

Ir affine(u64 n, u8 start, u8 step) {
    Node node;
    node.kind = Kind::Affine;
    node.a = node.length = BigInt(n);
    node.affine_start = start;
    node.affine_step = step;
    return Ir{{}, {node}, 0, BigInt(n)};
}

bool fixtures() {
    const std::array<u8, 1> one{0xa5};
    for (const auto bytes : {std::span<const u8>{}, std::span<const u8>(one)}) {
        SpanSource source(bytes);
        std::vector<u8> reference;
        for (u32 threads : {1u, 1u, 4u, 4u}) {
            const auto ir = run_checked(source, Policy{}, RunOptions{threads});
            if (!ir.ok()) { std::cerr << "run: " << measure_code_name(ir.code()) << '\n'; return false; }
            if (bytes.empty() != (ir.value().nodes[ir.value().root].kind == Kind::Empty)) return false;
            auto wire = e6g::check_wire(ir.value(), bytes);
            if (!wire.ok()) { std::cerr << "wire: " << measure_code_name(wire.code()) << '\n'; return false; }
            if (reference.empty()) reference = std::move(wire).value().bytes;
            else if (reference != wire.value().bytes) return false;
        }
    }
    return true;
}

bool candidates() {
    const std::array<u8, 4> bytes{8, 9, 10, 11};
    SpanSource source(bytes);
    Provenance prov;
    prov.length = source.size();
    Policy policy;
    std::vector<Segment> tree{{BigInt{}, source.size(), 0, 8}};
    Candidate c;
    c.where = tree.front();
    c.verified = true;
    c.fragment = affine(bytes.size(), 8, 1);
    CandidateSet set;
    set.items = {c, c};
    SelectionInput input{set, tree, prov, policy, &source};
    auto selected = select(input);
    if (!selected.ok() || selected.value().nodes[selected.value().root].kind != Kind::Affine) return false;
    auto bad = c;
    bad.fragment = affine(bytes.size(), 9, 1);
    set.items.push_back(bad);
    auto result = select(input);
    if (result.ok() || result.code() != Code::Invalid) return false;
    // A well-formed unary concat is noncanonical and must not be admitted.
    Node concat;
    concat.kind = Kind::Concat;
    concat.args = {0};
    concat.length = c.fragment.total_length;
    bad = c;
    bad.fragment.nodes.push_back(concat);
    bad.fragment.root = 1;
    set.items = {bad};
    return !select(input).ok();
}

bool cost() {
    std::array<u8, 256> bytes{};
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<u8>(i);
    SpanSource source(bytes);
    Provenance prov;
    prov.length = source.size();
    Policy policy;
    CandidateSet none;
    const std::vector<Segment> tree{{BigInt{}, source.size(), 0, 7}};
    const auto ir = select({none, tree, prov, policy, &source});
    if (!ir.ok() || ir.value().atoms.size() != 1 || ir.value().atoms.front().klass != 0) return false;
    const auto wire = e6g::check_wire(ir.value(), bytes);
    const auto score = estimate_bits_checked(ir.value());
    // OPAQUE counts the raw bytes in both the wire and the model.
    return wire.ok() && score.ok() && score.value() == BigInt(8 * (wire.value().bytes.size() + bytes.size()) + 128);
}
}  // namespace

int main() {
    if (!fixtures()) { std::cerr << "fixture smoke failed\n"; return 1; }
    if (!candidates()) { std::cerr << "candidate checks failed\n"; return 1; }
    if (!cost()) { std::cerr << "cost checks failed\n"; return 1; }
}
