// C16 local, exact structural identities. This is not E2's capped key.
#pragma once

#include <map>
#include <string>
#include <vector>

#include "mapr/e2/e2_term.hpp"

namespace marp::v2::e6_detail {

// Inputs must already be well-formed canonical terms with verified atom
// digests; this helper does not perform those checks. IDs are private to one
// pool and useful only for equality. Never rank by their numeric values:
// allocation order is not canonical.
class StructuralIdentities {
public:
    Result<u32> intern(const Ir& ir);
    Result<int> compare(u32 lhs, u32 rhs) const;

private:
    struct Descriptor {
        Kind kind = Kind::Empty;
        std::vector<u32> children;
        BigInt a, b;
        u8 morph = 0, predictor_id = 0, morph_k = 0;
        u64 lfsr_conn = 0, lfsr_init = 0;
        u8 affine_start = 0, affine_step = 0;
        u32 predictor_param = 0;
        BigInt atom_length;
        std::array<u8, 32> atom_digest{};
    };
    std::map<std::string, u32> interned_;
    std::vector<Descriptor> entries_;
};

}  // namespace marp::v2::e6_detail
