#pragma once

#include <optional>
#include <span>
#include <string>
#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace e6g {

struct SelectCase {
    std::string id;
    std::vector<marp::v2::u8> source;
    std::vector<marp::v2::Segment> tree;
    marp::v2::CandidateSet candidates;
    marp::v2::MeasureCode expected_code = marp::v2::MeasureCode::Ok;
    std::optional<marp::v2::Kind> expected_kind;
    std::optional<marp::v2::u64> expected_lfsr_init;
    bool expect_no_candidate_admitted = false;
};

[[nodiscard]] marp::v2::MeasureResult<marp::v2::Ir> atom_term(
    std::span<const marp::v2::u8> payload);
[[nodiscard]] marp::v2::MeasureResult<marp::v2::Ir> zero_term(
    const marp::v2::BigInt& length);
[[nodiscard]] marp::v2::MeasureResult<marp::v2::Ir> lfsr_term(
    const marp::v2::BigInt& length, marp::v2::u64 connection,
    marp::v2::u64 initial_state);
[[nodiscard]] marp::v2::MeasureResult<marp::v2::Ir> noncanonical_atom_concat(
    std::span<const marp::v2::u8> payload);
[[nodiscard]] marp::v2::Candidate candidate_for(
    marp::v2::Segment where, marp::v2::Ir fragment);
[[nodiscard]] std::vector<SelectCase> make_select_cases();
[[nodiscard]] SelectCase make_truncation_identity_case();
[[nodiscard]] std::string sha256_hex(std::span<const marp::v2::u8> bytes);
[[nodiscard]] marp::v2::MeasureResult<std::string> ir_fingerprint(
    const marp::v2::Ir& ir);

}  // namespace e6g
