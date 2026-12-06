#include "e6g_cases.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include "mapr/e4/e4_measure.hpp"

namespace {

using marp::v2::BigInt;
using marp::v2::MeasureCode;
using marp::v2::u8;
using marp::v2::u64;

[[nodiscard]] bool read_exact(const e6g::FixtureOptions& options, std::string_view id,
                              u64 offset, std::span<u8> output) {
    const auto source = e6g::open_source(id, options);
    return source->read(BigInt(offset), output) == MeasureCode::Ok;
}

[[nodiscard]] bool test_small_and_random_access(const e6g::FixtureOptions& options) {
    const auto empty = e6g::open_source("F00", options);
    const auto one = e6g::open_source("F01", options);
    if (empty->size() != BigInt(0u) || one->size() != BigInt(1u)) return false;
    std::array<u8, 1u> single{};
    if (one->read(BigInt(0u), single) != MeasureCode::Ok || single[0] != 0xa5u) return false;

    std::array<u8, 128u> first{};
    std::array<u8, 128u> second{};
    if (!read_exact(options, "F03", 0u, first) ||
        !read_exact(options, "F03", 64u * 1024u, second) || first != second) return false;

    std::array<u8, 8192u> grammar{};
    if (!read_exact(options, "F08", 0u, grammar)) return false;
    for (std::size_t index = 0u; index < 4096u; ++index) {
        const u8 expected = index == 1u
                                ? static_cast<u8>(grammar[index] ^ 0x5au)
                                : grammar[index];
        if (grammar[4096u + index] != expected) return false;
    }
    if (static_cast<u8>(grammar[4097u] ^ 0x5au) != grammar[1u]) return false;
    return true;
}

[[nodiscard]] bool test_real_fixture_identities(const e6g::FixtureOptions& options) {
    const auto real = e6g::identify_fixture("F11", options);
    const auto coded = e6g::identify_fixture("F12", options);
    return real.ok() && real.value().bytes == 1'038'503u &&
           real.value().sha256 == "1b721544e2e0a51e8aca6febccf1644082d47dc6cb368e353d365fb18e62108d" &&
           coded.ok() && coded.value().bytes == 1'048'754u &&
           coded.value().sha256 == "7c02efe4b433ed0cbae50dc485c5b8afe69f78cf35738cf57451eb01885ab30c";
}

[[nodiscard]] bool test_near_fixture_identity(const e6g::FixtureOptions& options) {
    const auto fixture = e6g::identify_fixture("F09", options);
    return fixture.ok() && fixture.value().bytes == 1'024'000u &&
           fixture.value().sha256 == "d7945d8bc097047c96aebf53870d6ec920ec82646e9fde1b9df13b3979218dc5";
}

}  // namespace

int main(int argc, char** argv) {
    e6g::FixtureOptions options;
    options.root = argc > 1 ? argv[1] : "..";
    options.real_is_external = false;
    options.coded_path = "specs_and_reports/v2/corpus/E6/real/F12.zlib";
    options.coded_is_external = false;

    const bool small_ok = test_small_and_random_access(options);
    const bool near_ok = test_near_fixture_identity(options);
    const bool real_ok = test_real_fixture_identities(options);
    std::cout << "E6-G fixture random access: " << (small_ok ? "PASS" : "FAIL") << '\n'
              << "E6-G F09 identity: " << (near_ok ? "PASS" : "FAIL") << '\n'
              << "E6-G F11/F12 registration: " << (real_ok ? "PASS" : "FAIL") << '\n';
    return small_ok && near_ok && real_ok ? 0 : 1;
}
