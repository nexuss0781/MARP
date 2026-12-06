// C19 positive probe (must compile): the control for the three negative
// probes in this directory.
//
// Same include set, same `run` call shape, minus the plugin argument.  If this
// file fails to compile, the negative probes prove nothing: their failure
// would come from the include set, not from the plugin parameter.
#include "mapr/e6/e6_plan.hpp"
#include "mapr/e6/e6_plugin.hpp"

namespace c19_probe {

using namespace marp::v2;

void probe(Source& source, const Policy& policy) {
    (void)run(source, policy);
    (void)run(source, policy, RunOptions{});
}

}  // namespace c19_probe
