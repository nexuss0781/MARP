#pragma once

#include <cstdio>

#include "mapr/e2/e2_term.hpp"

namespace e6g {

// Bounded private IPC format used only by the C16 size-only worker. It is not
// MARP wire and deliberately contains no E3/E4 Source declaration.
inline constexpr marp::v2::u64 transport_payload_cap = 1ull << 30;
inline constexpr marp::v2::u64 transport_record_cap = marp::v2::kMaxRecordsSpec;

[[nodiscard]] bool put_u64(std::FILE* file, marp::v2::u64 value);
[[nodiscard]] bool get_u64(std::FILE* file, marp::v2::u64& value);
[[nodiscard]] bool put_bigint(std::FILE* file, const marp::v2::BigInt& value);
[[nodiscard]] bool get_bigint(std::FILE* file, marp::v2::BigInt& value);
[[nodiscard]] bool put_ir(std::FILE* file, const marp::v2::Ir& ir);
[[nodiscard]] marp::v2::Result<marp::v2::Ir> get_ir(std::FILE* file);

}  // namespace e6g
