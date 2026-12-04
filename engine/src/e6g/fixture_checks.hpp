#pragma once

#include <filesystem>
#include <string>

namespace e6g {
struct FixtureEvidence {
    std::string inventory;
    std::string rows;
    std::string logs;
    std::string coverage;
    std::string determinism;
    std::string atom_labels;
    std::string report_rows;
    bool failed = false;
};
FixtureEvidence check_fixtures(const std::filesystem::path&, const std::filesystem::path&, const std::filesystem::path&);

struct SelectorEvidence {
    std::string log;
    std::string rows;
    bool failed = false;
};
SelectorEvidence check_selector();
}  // namespace e6g
