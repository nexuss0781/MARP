// C19 negative probe (must NOT compile): `run(source, policy, RunOptions,
// Plugin*)`.
//
// CI compiles this file and requires the compilation to fail, so the option
// overload cannot smuggle a plugin parameter either.
#include "mapr/e6/e6_plan.hpp"
#include "mapr/e6/e6_plugin.hpp"

namespace c19_probe {

using namespace marp::v2;

void probe(Source& source, const Policy& policy, Plugin* other) {
    (void)run(source, policy, RunOptions{}, other);
}

}  // namespace c19_probe
