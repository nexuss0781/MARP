// One-time deterministic zlib fixture generation, not linked to the gate.
#include <cstdio>
#include <vector>
#include <zlib.h>

#include "classify_cases.hpp"

int main() {
    const auto payload = e6g::signature(4);
    auto length = compressBound(payload.size());
    std::vector<unsigned char> result(length);
    if (compress2(result.data(), &length, payload.data(), payload.size(), Z_BEST_COMPRESSION) != Z_OK) return 1;
    return std::fwrite(result.data(), 1, length, stdout) == length && std::fflush(stdout) == 0 ? 0 : 1;
}
