#include "ir_transport.hpp"

#include <array>
#include <memory>
#include <string>
#include <type_traits>

namespace e6g {
using namespace marp::v2;

bool put_u64(std::FILE* f, u64 v) {
    std::array<u8, 8> data{};
    for (auto& b : data) { b = static_cast<u8>(v); v >>= 8; }
    return std::fwrite(data.data(), 1, data.size(), f) == data.size();
}

bool get_u64(std::FILE* f, u64& v) {
    std::array<u8, 8> data{};
    if (std::fread(data.data(), 1, data.size(), f) != data.size()) return false;
    v = 0;
    for (std::size_t i = data.size(); i-- > 0;) v = (v << 8) | data[i];
    return true;
}

namespace {
constexpr u64 magic = 0x314350493647ull; // G6IPC1
constexpr u64 records = 1u << 18;

bool big_write(std::FILE* f, const BigInt& v) {
    const auto data = v.to_le_bytes();
    return data.size() <= 8192 && put_u64(f, data.size())
        && (data.empty() || std::fwrite(data.data(), 1, data.size(), f) == data.size());
}

bool big_read(std::FILE* f, BigInt& v) {
    u64 n = 0;
    if (!get_u64(f, n) || n > 8192) return false;
    std::string data(n, '\0');
    if (n != 0 && std::fread(data.data(), 1, n, f) != n) return false;
    const auto result = BigInt::from_le_bytes(data);
    if (!result.ok()) return false;
    v = result.value();
    return true;
}

template<class T>
bool narrow(std::FILE* f, T& v) {
    u64 n = 0;
    if (!get_u64(f, n) || static_cast<T>(n) != n) return false;
    v = static_cast<T>(n);
    return true;
}
}  // namespace

bool put_ir(std::FILE* f, const Ir& ir) {
    if (ir.nodes.size() > records || ir.atoms.size() > records || !put_u64(f, magic)
        || !put_u64(f, ir.atoms.size()) || !put_u64(f, ir.nodes.size())
        || !put_u64(f, ir.root) || !big_write(f, ir.total_length)) return false;
    u64 used = 0;
    for (const auto& a : ir.atoms) {
        const auto n = a.payload.size();
        if (n == 0 || n > kAtomMax || n > transport_cap - used || a.length != BigInt(n)
            || !put_u64(f, a.klass) || !put_u64(f, a.flags) || !put_u64(f, n)
            || std::fwrite(a.sha256.data(), 1, a.sha256.size(), f) != a.sha256.size()
            || std::fwrite(a.payload.data(), 1, n, f) != n) return false;
        used += n;
    }
    u64 edges = 0;
    for (const auto& n : ir.nodes) {
        if (n.args.size() > records - edges || !put_u64(f, static_cast<u8>(n.kind))
            || !put_u64(f, n.flags) || !put_u64(f, n.args.size())) return false;
        edges += n.args.size();
        for (u32 id : n.args) if (!put_u64(f, id)) return false;
        if (!big_write(f, n.a) || !big_write(f, n.b) || !big_write(f, n.length)
            || !put_u64(f, n.morph) || !put_u64(f, n.morph_k) || !put_u64(f, n.lfsr_conn)
            || !put_u64(f, n.lfsr_init) || !put_u64(f, n.affine_start) || !put_u64(f, n.affine_step)
            || !put_u64(f, n.predictor_id) || !put_u64(f, n.predictor_param)) return false;
    }
    return true;
}

Result<Ir> get_ir(std::FILE* f) {
    Ir ir;
    u64 header = 0, na = 0, nn = 0;
    if (!get_u64(f, header) || header != magic || !get_u64(f, na) || na > records
        || !get_u64(f, nn) || nn == 0 || nn > records || !narrow(f, ir.root)
        || !big_read(f, ir.total_length)) return Code::Invalid;
    u64 used = 0;
    for (u64 i = 0; i < na; ++i) {
        Atom a;
        u64 n = 0;
        if (!narrow(f, a.klass) || !narrow(f, a.flags) || !get_u64(f, n) || n == 0 || n > kAtomMax
            || n > transport_cap - used || std::fread(a.sha256.data(), 1, a.sha256.size(), f) != a.sha256.size()) {
            return Code::Invalid;
        }
        auto owner = std::make_shared<std::vector<u8>>(n);
        if (std::fread(owner->data(), 1, n, f) != n) return Code::Invalid;
        a.length = BigInt(n);
        a.payload = *owner;
        a.owner = std::move(owner);
        ir.atoms.push_back(std::move(a));
        used += n;
    }
    u64 edges = 0;
    for (u64 i = 0; i < nn; ++i) {
        Node n;
        u8 kind = 0;
        u64 argc = 0;
        if (!narrow(f, kind) || !parse_kind(kind, n.kind) || !narrow(f, n.flags)
            || !get_u64(f, argc) || argc > records - edges) return Code::Invalid;
        edges += argc;
        n.args.resize(argc);
        for (auto& arg : n.args) if (!narrow(f, arg)) return Code::Invalid;
        if (!big_read(f, n.a) || !big_read(f, n.b) || !big_read(f, n.length)
            || !narrow(f, n.morph) || !narrow(f, n.morph_k) || !get_u64(f, n.lfsr_conn)
            || !get_u64(f, n.lfsr_init) || !narrow(f, n.affine_start) || !narrow(f, n.affine_step)
            || !narrow(f, n.predictor_id) || !narrow(f, n.predictor_param)) return Code::Invalid;
        ir.nodes.push_back(std::move(n));
    }
    return ir;
}
}  // namespace e6g
