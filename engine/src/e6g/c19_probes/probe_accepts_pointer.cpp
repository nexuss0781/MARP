// C19 negative probe (must NOT compile): `run(source, policy, Plugin*)`.
//
// The default path accepts no plugin pointer.  CI compiles this file and
// requires the compilation to fail; a success means a plugin parameter exists
// on `run` and C19's default-path claim is false.
#include "mapr/e6/e6_plan.hpp"
#include "mapr/e6/e6_plugin.hpp"

namespace c19_probe {

using namespace marp::v2;

struct Nothing final : Plugin {
    [[nodiscard]] std::string_view id() const override { return "probe"; }
    [[nodiscard]] Result<std::vector<Candidate>> propose(Source&, const Segment&) override {
        return std::vector<Candidate>{};
    }
};

void probe(Source& source, const Policy& policy, Plugin* other) {
    Nothing plugin;
    (void)plugin;
    (void)run(source, policy, other);
}

}  // namespace c19_probe
