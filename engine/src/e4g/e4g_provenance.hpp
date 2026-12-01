// e4g_provenance.hpp — E4-G provenance check interface.
#ifndef MARP_V2_E4G_PROVENANCE_HPP
#define MARP_V2_E4G_PROVENANCE_HPP
#include "e4g_corpus.hpp"
namespace marp::v2::e4g {
void run_provenance_checks(const std::vector<CorpusFixture>& corpus, Evidence& ev, GateLog& log);
}  // namespace marp::v2::e4g
#endif
