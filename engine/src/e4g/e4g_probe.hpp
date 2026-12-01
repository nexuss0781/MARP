// e4g_probe.hpp — E4-G full probe reproduction and coverage checks.
#ifndef MARP_V2_E4G_PROBE_HPP
#define MARP_V2_E4G_PROBE_HPP
#include <vector>
#include "e4g_corpus.hpp"
#include "e4g_segment.hpp"
namespace marp::v2::e4g {
void run_probe_checks(const std::vector<CorpusFixture>& corpus,
                      const std::vector<SegmentedFixture>& segmented,
                      Evidence& ev, GateLog& log);
bool write_segments_tsv(const std::filesystem::path& path,
                        const std::vector<SegmentedFixture>& segmented);
}  // namespace marp::v2::e4g
#endif
