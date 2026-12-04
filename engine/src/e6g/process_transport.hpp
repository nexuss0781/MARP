#pragma once

#include "mapr/e2/e2_term.hpp"
#include "mapr/e4/e4_measure.hpp"

namespace e6g {
struct CheckedWire {
    std::vector<marp::v2::u8> bytes;
    marp::v2::u64 covered = 0;
    marp::v2::u64 stored_atoms = 0;
};
marp::v2::MeasureResult<CheckedWire> check_wire(
    const marp::v2::Ir&, std::span<const marp::v2::u8> expected);
}
