#pragma once

#include <cstdio>

#include "mapr/e2/e2_term.hpp"

namespace e6g {
// Bounded harness IPC, not MARP wire. Neither side includes the other's Source.
inline constexpr marp::v2::u64 transport_cap = 32ull << 20;
bool put_u64(std::FILE*, marp::v2::u64);
bool get_u64(std::FILE*, marp::v2::u64&);
bool put_ir(std::FILE*, const marp::v2::Ir&);
marp::v2::Result<marp::v2::Ir> get_ir(std::FILE*);
}  // namespace e6g
