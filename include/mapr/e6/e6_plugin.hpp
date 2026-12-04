#pragma once

#include <string_view>
#include <vector>

#include "mapr/e5/e5_structure.hpp"

namespace marp::v2 {

// Proposal interface only. No registration, loading or default plugin path.
struct Plugin {
    virtual ~Plugin() = default;
    virtual std::string_view id() const = 0;
    virtual Result<std::vector<Candidate>> propose(Source&, const Segment&) = 0;
};

}  // namespace marp::v2
