#include <array>
#include <iostream>

#include "classify_cases.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_plugin.hpp"

int main() {
    using marp::v2::classify_atom;
    bool ok = e6g::kat_h2_bound();
    const std::array<std::uint8_t, 2> sparse_at_half{0, 255};
    const std::array<std::uint8_t, 3> below_half{0, 255, 255};
    ok &= classify_atom({}) == 0;
    ok &= classify_atom(sparse_at_half) == 1;
    ok &= classify_atom(below_half) == 2;
    const std::array<unsigned, 8> expected{0, 1, 2, 6, 4, 5, 6, 6};
    for (unsigned klass = 0; klass < expected.size(); ++klass) {
        const auto bytes = e6g::signature(klass);
        const auto label = classify_atom(bytes);
        const bool pass = label == expected[klass] && classify_atom(bytes) == label;
        if (!pass) std::cerr << "4 KiB signature " << klass << " returned " << +label << '\n';
        ok &= pass;
    }
    for (const unsigned klass : {3u, 7u}) {
        const auto bytes = e6g::extended_signature(klass);
        const auto label = classify_atom(bytes);
        if (label != klass) std::cerr << "extended signature " << klass << " returned " << +label << '\n';
        ok &= label == klass;
    }
    return ok ? 0 : 1;
}
