#include "ir_transport.hpp"

#include <array>
#include <limits>
#include <memory>
#include <string>

namespace e6g {
namespace {

using namespace marp::v2;
constexpr u64 kMagic = 0x314950363143ull;  // C16IP1
constexpr u64 kBigIntPayloadCap = 8192u;

[[nodiscard]] bool narrow_u64(std::FILE* file, u8& value) {
    u64 wide = 0u;
    if (!get_u64(file, wide) || wide > std::numeric_limits<u8>::max()) return false;
    value = static_cast<u8>(wide);
    return true;
}

[[nodiscard]] bool narrow_u64(std::FILE* file, u32& value) {
    u64 wide = 0u;
    if (!get_u64(file, wide) || wide > std::numeric_limits<u32>::max()) return false;
    value = static_cast<u32>(wide);
    return true;
}

}  // namespace

bool put_u64(std::FILE* file, marp::v2::u64 value) {
    std::array<u8, 8> bytes{};
    for (u8& byte : bytes) {
        byte = static_cast<u8>(value & 0xffu);
        value >>= 8u;
    }
    return std::fwrite(bytes.data(), 1u, bytes.size(), file) == bytes.size();
}

bool get_u64(std::FILE* file, marp::v2::u64& value) {
    std::array<u8, 8> bytes{};
    if (std::fread(bytes.data(), 1u, bytes.size(), file) != bytes.size()) return false;
    value = 0u;
    for (std::size_t position = bytes.size(); position > 0u; --position) {
        value = (value << 8u) | bytes[position - 1u];
    }
    return true;
}

bool put_bigint(std::FILE* file, const marp::v2::BigInt& value) {
    const std::vector<u8> bytes = value.to_le_bytes();
    if (bytes.size() > kBigIntPayloadCap || !put_u64(file, static_cast<u64>(bytes.size()))) {
        return false;
    }
    return bytes.empty() || std::fwrite(bytes.data(), 1u, bytes.size(), file) == bytes.size();
}

bool get_bigint(std::FILE* file, marp::v2::BigInt& value) {
    using namespace marp::v2;
    u64 count = 0u;
    if (!get_u64(file, count) || count > kBigIntPayloadCap) return false;
    std::string bytes(static_cast<std::size_t>(count), '\0');
    if (count != 0u && std::fread(bytes.data(), 1u, bytes.size(), file) != bytes.size()) {
        return false;
    }
    const auto parsed = BigInt::from_le_bytes(bytes);
    if (!parsed.ok()) return false;
    value = parsed.value();
    return true;
}

bool put_ir(std::FILE* file, const marp::v2::Ir& ir) {
    using namespace marp::v2;
    if (ir.nodes.empty() || ir.nodes.size() > transport_record_cap ||
        ir.atoms.size() > transport_record_cap || ir.root >= ir.nodes.size() ||
        !put_u64(file, kMagic) || !put_u64(file, static_cast<u64>(ir.atoms.size())) ||
        !put_u64(file, static_cast<u64>(ir.nodes.size())) ||
        !put_u64(file, ir.root) || !put_bigint(file, ir.total_length)) {
        return false;
    }

    u64 payload_bytes = 0u;
    for (const Atom& atom : ir.atoms) {
        const u64 length = static_cast<u64>(atom.payload.size());
        if (length == 0u || length > kAtomMax ||
            payload_bytes > transport_payload_cap - length ||
            atom.length != BigInt(length) || !put_u64(file, atom.klass) ||
            !put_u64(file, atom.flags) || !put_u64(file, length) ||
            std::fwrite(atom.sha256.data(), 1u, atom.sha256.size(), file) != atom.sha256.size() ||
            std::fwrite(atom.payload.data(), 1u, atom.payload.size(), file) != atom.payload.size()) {
            return false;
        }
        payload_bytes += length;
    }

    u64 edge_count = 0u;
    for (const Node& node : ir.nodes) {
        if (node.args.size() > transport_record_cap - edge_count ||
            !put_u64(file, static_cast<u8>(node.kind)) || !put_u64(file, node.flags) ||
            !put_u64(file, static_cast<u64>(node.args.size()))) {
            return false;
        }
        edge_count += static_cast<u64>(node.args.size());
        for (const u32 child : node.args) {
            if (!put_u64(file, child)) return false;
        }
        if (!put_bigint(file, node.a) || !put_bigint(file, node.b) ||
            !put_bigint(file, node.length) || !put_u64(file, node.morph) ||
            !put_u64(file, node.morph_k) || !put_u64(file, node.lfsr_conn) ||
            !put_u64(file, node.lfsr_init) || !put_u64(file, node.affine_start) ||
            !put_u64(file, node.affine_step) || !put_u64(file, node.predictor_id) ||
            !put_u64(file, node.predictor_param)) {
            return false;
        }
    }
    return true;
}

marp::v2::Result<marp::v2::Ir> get_ir(std::FILE* file) {
    using namespace marp::v2;
    Ir ir;
    u64 magic = 0u;
    u64 atom_count = 0u;
    u64 node_count = 0u;
    if (!get_u64(file, magic) || magic != kMagic || !get_u64(file, atom_count) ||
        atom_count > transport_record_cap || !get_u64(file, node_count) ||
        node_count == 0u || node_count > transport_record_cap ||
        !narrow_u64(file, ir.root) || !get_bigint(file, ir.total_length) ||
        ir.root >= node_count) {
        return Code::Invalid;
    }

    u64 payload_bytes = 0u;
    ir.atoms.reserve(static_cast<std::size_t>(atom_count));
    for (u64 index = 0u; index < atom_count; ++index) {
        Atom atom;
        u64 length = 0u;
        if (!narrow_u64(file, atom.klass) || !narrow_u64(file, atom.flags) ||
            !get_u64(file, length) || length == 0u || length > kAtomMax ||
            payload_bytes > transport_payload_cap - length ||
            std::fread(atom.sha256.data(), 1u, atom.sha256.size(), file) != atom.sha256.size()) {
            return Code::Invalid;
        }
        auto payload = std::make_shared<std::vector<u8>>(static_cast<std::size_t>(length));
        if (std::fread(payload->data(), 1u, payload->size(), file) != payload->size()) {
            return Code::Invalid;
        }
        atom.length = BigInt(length);
        atom.payload = std::span<const u8>(payload->data(), payload->size());
        atom.owner = payload;
        ir.atoms.push_back(std::move(atom));
        payload_bytes += length;
    }

    u64 edge_count = 0u;
    ir.nodes.reserve(static_cast<std::size_t>(node_count));
    for (u64 index = 0u; index < node_count; ++index) {
        Node node;
        u8 kind = 0u;
        u64 argument_count = 0u;
        if (!narrow_u64(file, kind) || !parse_kind(kind, node.kind) ||
            !narrow_u64(file, node.flags) || !get_u64(file, argument_count) ||
            argument_count > transport_record_cap - edge_count) {
            return Code::Invalid;
        }
        edge_count += argument_count;
        node.args.resize(static_cast<std::size_t>(argument_count));
        for (u32& child : node.args) {
            if (!narrow_u64(file, child)) return Code::Invalid;
        }
        if (!get_bigint(file, node.a) || !get_bigint(file, node.b) ||
            !get_bigint(file, node.length) || !narrow_u64(file, node.morph) ||
            !narrow_u64(file, node.morph_k) || !get_u64(file, node.lfsr_conn) ||
            !get_u64(file, node.lfsr_init) || !narrow_u64(file, node.affine_start) ||
            !narrow_u64(file, node.affine_step) || !narrow_u64(file, node.predictor_id) ||
            !narrow_u64(file, node.predictor_param)) {
            return Code::Invalid;
        }
        ir.nodes.push_back(std::move(node));
    }
    return ir;
}

}  // namespace e6g
