// e4g_segment.hpp — shared E4-G segmentation result interface.
#ifndef MARP_V2_E4G_SEGMENT_HPP
#define MARP_V2_E4G_SEGMENT_HPP
#include <string>
#include <vector>
#include "e4g_common.hpp"
#include "e4g_corpus.hpp"
namespace marp::v2::e4g {
struct SegmentedFixture {
    std::string id;
    std::vector<Segment> leaves;
    std::vector<Segment> tree;
};
void run_segment_checks(const std::vector<CorpusFixture>& corpus, Evidence& ev, GateLog& log,
                        std::vector<SegmentedFixture>& segmented);
}  // namespace marp::v2::e4g
#endif
