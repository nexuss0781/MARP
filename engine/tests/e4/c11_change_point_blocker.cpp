// Standalone C10 witness for the C11 ChangePoint/locality conflict.
// See REPORT/E4/C11-PROBE-REPORT.md for the compile command and interpretation.
#include "mapr/e4/e4_segment.hpp"

#include <algorithm>
#include <iostream>
#include <vector>

int main() {
    using namespace marp::v2;
    std::vector<u8> a(8192, 255), b(8192, 255);
    std::fill(a.begin(), a.begin() + 4096, 0);
    for (std::size_t i = 0; i < 4096; i += 6) a[i] = 1;
    SpanSource sa(a), sb(b);
    const auto ca = change_points(sa);
    const auto cb = change_points(sb);
    const auto gear = boundaries_for_scale(sa, 64);
    if (!ca.ok() || !cb.ok() || !gear.ok()) return 2;
    const auto contains_4096 = [](const std::vector<u64>& points) {
        return std::find(points.begin(), points.end(), 4096) != points.end();
    };
    const bool same_range = std::equal(a.begin() + 4096, a.begin() + 4097,
                                       b.begin() + 4096);
    std::cout << "A points: " << boundaries_text(ca.value()) << '\n'
              << "B points: " << boundaries_text(cb.value()) << '\n'
              << "A gear contains 4096: " << contains_4096(gear.value()) << '\n'
              << "[4096,4097) equal: " << same_range << '\n';
    return !contains_4096(gear.value()) && contains_4096(ca.value()) && !contains_4096(cb.value()) && same_range ? 0 : 1;
}
