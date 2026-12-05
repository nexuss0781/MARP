#include <iostream>

#include "mapr/e2/e2_canon.hpp"
#include "structural_identity.hpp"

using namespace marp::v2;
using marp::v2::e6_detail::StructuralIdentities;

static Ir lfsr(u64 init) {
    Node n;
    n.kind = Kind::Lfsr;
    n.a = n.length = BigInt(1024);
    n.lfsr_conn = 0x80000001;
    n.lfsr_init = init;
    return Ir{{}, {n}, 0, BigInt(1024)};
}

static Ir wide(u64 last) {
    Ir ir;
    Node root;
    root.kind = Kind::Concat;
    constexpr u32 count = 50000;
    ir.nodes.reserve(count + 1);
    root.args.reserve(count);
    for (u32 i = 0; i < count; ++i) {
        Node n = lfsr(i + 1).nodes[0];
        if (i == count - 1) n.lfsr_init = last;
        ir.nodes.push_back(n);
        root.args.push_back(i);
    }
    root.length = BigInt(static_cast<u64>(count) * 1024);
    ir.total_length = root.length;
    ir.root = count;
    ir.nodes.push_back(std::move(root));
    return ir;
}

static Ir pair(u64 first, u64 second, bool swap_storage) {
    Ir ir;
    ir.nodes.push_back(lfsr(swap_storage ? second : first).nodes[0]);
    ir.nodes.push_back(lfsr(swap_storage ? first : second).nodes[0]);
    Node root;
    root.kind = Kind::Concat;
    root.args = swap_storage ? std::vector<u32>{1, 0} : std::vector<u32>{0, 1};
    root.length = BigInt(2048);
    ir.nodes.push_back(root);
    ir.root = 2;
    ir.total_length = root.length;
    return ir;
}

static bool layout_and_children() {
    StructuralIdentities pool;
    const auto a = pool.intern(pair(1, 257, false));
    const auto b = pool.intern(pair(1, 257, true));
    const auto c = pool.intern(pair(257, 1, false));
    if (!a.ok() || !b.ok() || !c.ok() || a.value() != b.value() || a.value() == c.value()) return false;
    const auto cmp = pool.compare(a.value(), c.value());
    if (!cmp.ok() || cmp.value() >= 0) return false;
    StructuralIdentities reverse_pool;
    const auto d = reverse_pool.intern(pair(257, 1, false));
    const auto e = reverse_pool.intern(pair(1, 257, false));
    const auto rev = reverse_pool.compare(d.value(), e.value());
    return d.ok() && e.ok() && rev.ok() && rev.value() > 0;
}

static bool atom_identity() {
    Ir a;
    Atom x;
    x.length = BigInt(1);
    x.sha256[0] = 42;
    a.atoms = {x};
    Node atom;
    atom.kind = Kind::Atom;
    atom.length = BigInt(1);
    a.nodes = {atom};
    a.total_length = BigInt(1);
    Ir b = a;
    b.atoms.insert(b.atoms.begin(), Atom{});
    b.nodes[0].a = BigInt(1); // Different table index, same payload identity.
    StructuralIdentities pool;
    const auto ia = pool.intern(a);
    const auto ib = pool.intern(b);
    if (!ia.ok() || !ib.ok() || ia.value() != ib.value()) return false;
    b.atoms[1].sha256[31] = 1;
    const auto ic = pool.intern(b);
    if (!ic.ok() || ic.value() == ia.value()) return false;
    const auto order = pool.compare(ia.value(), ic.value());
    return order.ok() && order.value() < 0;
}

int main() {
    if (!layout_and_children() || !atom_identity()) return 8;
    for (bool reversed : {false, true}) {
        StructuralIdentities pool;
        auto a = pool.intern(lfsr(reversed ? 257 : 1));
        auto b = pool.intern(lfsr(reversed ? 1 : 257));
        if (!a.ok() || !b.ok() || a.value() == b.value()) return 1;
        auto cmp = pool.compare(a.value(), b.value());
        if (!cmp.ok() || cmp.value() != (reversed ? 1 : -1)) return 2;
        auto duplicate = pool.intern(lfsr(reversed ? 257 : 1));
        if (!duplicate.ok() || duplicate.value() != a.value()) return 3;
    }
    const auto a = wide(50000);
    const auto b = wide(50001);
    if (!check_well_formed(a).ok() || !check_well_formed(b).ok() ||
        !check_canonical(a).ok() || !check_canonical(b).ok()) {
        std::cerr << "collision terms are not canonical\n";
        return 7;
    }
    const auto ka = canonical_key(a, a.root);
    const auto kb = canonical_key(b, b.root);
    if (ka.size() != 1048576 || ka != kb) {
        std::cerr << "expected capped E2 key collision: " << ka.size() << '\n';
        return 4;
    }
    StructuralIdentities pool;
    const auto ia = pool.intern(a);
    const auto ib = pool.intern(b);
    if (!ia.ok() || !ib.ok() || ia.value() == ib.value()) return 5;
    const auto order = pool.compare(ia.value(), ib.value());
    if (!order.ok() || order.value() >= 0) return 6;
    std::cout << "structural identity checks passed\n";
}
