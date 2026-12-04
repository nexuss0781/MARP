// MARP v2 — E5-G STRUCTURE gate — H3 oracle binding (implementation).
//
// Structure copy only: this file never evaluates a term.  The oracle does, and
// the gate compares that expansion against the source bytes.

#include "e5g_oracle.hpp"

#include <cstring>
#include <utility>

namespace marp::v2::e5g {
namespace {

// Read-only ByteSource over the payload vector the binding owns.
class PayloadSource final : public od::ByteSource {
public:
    explicit PayloadSource(std::shared_ptr<std::vector<std::uint8_t>> bytes)
        : bytes_(std::move(bytes)) {}

    [[nodiscard]] std::uint64_t size() const noexcept override { return bytes_->size(); }

    bool read_at(std::uint64_t offset, std::span<std::uint8_t> dst) const override {
        if (offset > bytes_->size()) return false;
        if (dst.size() > bytes_->size() - static_cast<std::size_t>(offset)) return false;
        std::memcpy(dst.data(), bytes_->data() + static_cast<std::size_t>(offset), dst.size());
        return true;
    }

private:
    std::shared_ptr<std::vector<std::uint8_t>> bytes_;
};

[[nodiscard]] od::NodeKind to_oracle_kind(Kind kind) {
    switch (kind) {
        case Kind::Empty: return od::NodeKind::Empty;
        case Kind::Atom: return od::NodeKind::Atom;
        case Kind::Zero: return od::NodeKind::Zero;
        case Kind::Concat: return od::NodeKind::Concat;
        case Kind::Repeat: return od::NodeKind::Repeat;
        case Kind::Slice: return od::NodeKind::Slice;
        case Kind::Morph: return od::NodeKind::Morph;
        case Kind::Xor: return od::NodeKind::Xor;
        case Kind::Interleave: return od::NodeKind::Interleave;
        case Kind::Lfsr: return od::NodeKind::Lfsr;
        case Kind::Affine: return od::NodeKind::Affine;
        case Kind::Predictor: return od::NodeKind::Predictor;
    }
    return od::NodeKind::Empty;
}

[[nodiscard]] od::BigInt to_oracle(const BigInt& value) {
    const std::vector<std::uint8_t> le = value.to_le_bytes();
    return od::BigInt::from_le_bytes(std::span<const std::uint8_t>(le.data(), le.size()));
}

}  // namespace

OracleBinding make_binding(const Ir& ir) {
    OracleBinding binding;
    auto blob = std::make_shared<std::vector<std::uint8_t>>();
    auto& container = binding.container;

    std::vector<std::uint64_t> atom_offsets(ir.atoms.size(), 0u);
    for (std::size_t i = 0; i < ir.atoms.size(); ++i) {
        atom_offsets[i] = blob->size();
        blob->insert(blob->end(), ir.atoms[i].payload.begin(), ir.atoms[i].payload.end());
        od::AtomRecord record;
        record.klass = ir.atoms[i].klass;
        record.length = static_cast<std::uint64_t>(ir.atoms[i].payload.size());
        std::memcpy(record.sha256.data(), ir.atoms[i].sha256.data(), 32u);
        record.payload_offset = atom_offsets[i];
        container.atoms.push_back(record);
    }

    container.nodes.reserve(ir.nodes.size());
    for (const Node& node : ir.nodes) {
        od::NodeRecord record;
        record.kind = to_oracle_kind(node.kind);
        record.args = node.args;
        if (node.kind == Kind::Atom) {
            const auto atom_id = node.a.to_u64_checked();
            record.atom_id = atom_id.has_value() ? static_cast<std::uint32_t>(*atom_id) : 0U;
        }
        switch (node.kind) {
            case Kind::Zero:
            case Kind::Lfsr:
            case Kind::Affine:
                record.param_a = to_oracle(node.a);
                break;
            case Kind::Slice:
            case Kind::Repeat:
                record.param_a = to_oracle(node.a);
                record.param_b = to_oracle(node.b);
                break;
            case Kind::Interleave: {
                const auto stride = node.a.to_u64_checked();
                record.stride = stride.has_value() ? static_cast<std::uint32_t>(*stride) : 0U;
                break;
            }
            default:
                break;
        }
        record.morph = node.morph;
        record.morph_k = node.morph_k;
        record.lfsr_conn = node.lfsr_conn;
        record.lfsr_init = node.lfsr_init;
        record.affine_start = node.affine_start;
        record.affine_step = node.affine_step;
        record.predictor_id = node.predictor_id;
        record.predictor_param = node.predictor_param;
        record.length = to_oracle(node.length);
        record.depth = 0U;
        container.nodes.push_back(std::move(record));
    }

    for (std::size_t i = 0; i < container.nodes.size(); ++i) {
        std::uint32_t max_child = 0U;
        for (const std::uint32_t arg : container.nodes[i].args) {
            if (arg < container.nodes.size() && container.nodes[arg].depth > max_child) {
                max_child = container.nodes[arg].depth;
            }
        }
        container.nodes[i].depth =
            (container.nodes[i].kind == od::NodeKind::Empty) ? 0U : (max_child + 1U);
    }

    container.trailer.root_id = ir.root;
    container.trailer.node_count = static_cast<std::uint32_t>(container.nodes.size());
    container.trailer.atom_count = static_cast<std::uint32_t>(container.atoms.size());
    container.total_length = to_oracle(ir.total_length);
    container.header.total_length_u64 = 0U;
    container.has_index = false;

    binding.payload = std::move(blob);
    binding.source = std::make_unique<PayloadSource>(binding.payload);
    return binding;
}

bool oracle_denote(const OracleBinding& binding, std::uint32_t node,
                   std::size_t max_bytes, std::vector<std::uint8_t>& out,
                   std::string& error) {
    out.clear();
    bool length_ok = true;
    const od::BigInt length = od::oracle_node_length(binding.container, node, length_ok);
    if (!length_ok) {
        error = "oracle: node length is not defined";
        return false;
    }
    if (!length.fits_u64()) {
        error = "oracle: denotation length exceeds u64";
        return false;
    }
    const std::uint64_t total = length.to_u64();
    if (total > static_cast<std::uint64_t>(max_bytes)) {
        error = "oracle: denotation above the gate's expansion cap";
        return false;
    }
    out.assign(static_cast<std::size_t>(total), 0u);
    marp::oracle::Diagnostic diag;
    const int rc = od::eval_node_range_iterative(
        binding.container, *binding.source, node, od::BigInt(0),
        std::span<std::uint8_t>(out.data(), out.size()), marp::oracle::Limits{}, &diag);
    if (rc != 0) {
        error = "oracle: evaluation failed: " + diag.message;
        return false;
    }
    return true;
}

bool oracle_length(const OracleBinding& binding, std::uint32_t node,
                   std::uint64_t& out) {
    bool ok = true;
    const od::BigInt length = od::oracle_node_length(binding.container, node, ok);
    if (!ok || !length.fits_u64()) return false;
    out = length.to_u64();
    return true;
}

std::array<std::uint8_t, 32> oracle_sha256(std::span<const std::uint8_t> bytes) {
    od::Sha256 hasher;
    hasher.update(bytes);
    return hasher.finalize();
}

std::uint32_t oracle_crc32(std::span<const std::uint8_t> bytes) {
    od::Crc32 crc;
    crc.update(bytes);
    return crc.value();
}

}  // namespace marp::v2::e5g
