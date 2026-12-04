#pragma once

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "mapr/e4/e4_measure.hpp"

namespace e6g {
inline constexpr auto default_real = "specs_and_reports/v2/W-V1/test_1mb.mapr";
inline constexpr auto default_coded = "specs_and_reports/v2/corpus/E6/real/F12.zlib";

struct Fixture {
    std::string id;
    std::string note;
    std::unique_ptr<marp::v2::Source> source;
};
std::vector<Fixture> corpus(const std::filesystem::path& root, const std::filesystem::path& real,
                            const std::filesystem::path& coded);
std::string source_sha256(const marp::v2::Source& source);
}  // namespace e6g
