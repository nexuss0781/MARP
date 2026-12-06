#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "mapr/e4/e4_measure.hpp"

namespace e6g {

struct FixtureOptions {
    std::filesystem::path root{"."};
    std::filesystem::path real_path;
    std::filesystem::path coded_path;
    bool real_is_external = false;
    bool coded_is_external = false;
};

struct FixtureInfo {
    std::string id;
    marp::v2::u64 bytes = 0;
    std::string sha256;
    std::string construction;
    std::string path;
};

[[nodiscard]] const std::vector<std::string>& fixture_ids();
[[nodiscard]] std::unique_ptr<marp::v2::Source> open_source(
    std::string_view id, const FixtureOptions& options);
[[nodiscard]] marp::v2::MeasureResult<FixtureInfo> identify_fixture(
    std::string_view id, const FixtureOptions& options);
[[nodiscard]] std::string sha256_hex(std::string_view bytes);

}  // namespace e6g
