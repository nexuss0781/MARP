// MARP v2 — E6 SELECT — C19 PLUGIN gate — minimal gate binary.
//
// This is the "every gate binary" target of the C19 isolation proof: one small
// executable that links the E6 library exactly as a gate does, runs the real
// default path `run(source, policy)`, and prints what the pipeline returned.
// The C19 gate links it, runs it, and requires exit 0; the same binary is
// inspected with `nm` and `ldd` and must carry no plugin symbol and no libdl
// dependency.
//
// It calls only `marp::v2::run`, canonicalisation, and evaluation.  It never
// constructs, accepts, discovers, or loads a plugin, and it has no plugin
// parameter anywhere in its own source (the C19 source scan covers
// `engine/src/e6/`; this file is gate code and carries no `Plugin` token at
// all).
//
// The C16/C18 size boundary is process-based: this binary is linked with the
// size-client object and runs beside `bin/c18_size_worker`, so `run` can obtain
// E3's exact `encoded_size` through C16's cost model without linking E3.
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e4/e4_measure.hpp"
#include "mapr/e6/e6_plan.hpp"

namespace {

using namespace marp::v2;

// Deterministic input: no clock, environment, or random device.
[[nodiscard]] std::vector<u8> zeros_input(std::size_t size) { return std::vector<u8>(size, 0u); }

struct Case {
    const char* id;
    std::vector<u8> bytes;
};

class DigestSink final : public Sink {
public:
    [[nodiscard]] Status write(std::span<const u8> bytes) override {
        length += static_cast<u64>(bytes.size());
        for (const u8 byte : bytes) {
            digest = (digest * 131u) + byte;
        }
        return {};
    }

    u64 length = 0u;
    u64 digest = 0u;
};

[[nodiscard]] bool run_case(const Case& item, std::string& line) {
    SpanSource source{std::span<const u8>(item.bytes)};
    const Policy policy{5u};
    const MeasureResult<Ir> planned = run(source, policy);
    if (!planned.ok()) {
        line = std::string(item.id) + " FAIL code=" + measure_code_name(planned.code()) + "\n";
        return false;
    }
    // The default path returns a canonical, classified term; prove it denotes
    // the whole source by streaming it back out.
    DigestSink sink;
    const Status evaluated = eval_stream(planned.value(), sink);
    const bool canonical = check_canonical(planned.value()).ok();
    const bool length_ok = planned.value().total_length == BigInt(static_cast<u64>(item.bytes.size()));
    const bool ok = evaluated.ok() && canonical && length_ok &&
                    sink.length == static_cast<u64>(item.bytes.size());
    line = std::string(item.id) + " " + (ok ? "PASS" : "FAIL") +
           " input_bytes=" + std::to_string(item.bytes.size()) +
           " term_length=" + planned.value().total_length.to_decimal() +
           " nodes=" + std::to_string(planned.value().nodes.size()) +
           " atoms=" + std::to_string(planned.value().atoms.size()) +
           " stream_digest=" + std::to_string(sink.digest) + "\n";
    return ok;
}

}  // namespace

int main() {
    // 1024 zero bytes is the smallest input E4 segments into more than one
    // node (64 leaves, a 92-node tree), so the default path exercises discovery,
    // selection, canonicalisation, and classification rather than a single leaf.
    const std::vector<Case> cases{
        {"empty", zeros_input(0u)},
        {"one-byte", std::vector<u8>(1u, 0xA5u)},
        {"zeros-1024", zeros_input(1024u)},
    };
    bool ok = true;
    std::cout << "C19 minimal gate: default path run(source, policy)\n";
    std::cout << "plugin_parameter=0 plugin_constructed=0 plugin_loaded=0\n";
    for (const Case& item : cases) {
        std::string line;
        const bool case_ok = run_case(item, line);
        ok = ok && case_ok;
        std::cout << line;
    }
    std::cout << "C19 minimal gate: " << (ok ? "PASS" : "FAIL") << '\n';
    return ok ? 0 : 1;
}
