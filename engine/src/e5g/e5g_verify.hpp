// e5g_verify.hpp — E5-G candidate verification (§12.4 step 4).
//
// Every returned candidate is checked against five independent requirements,
// in the order §12.4 lists them:
//
//   1. `where` lies inside the input and inside the region that was searched;
//   2. `check_well_formed(fragment)` passes (frozen E2);
//   3. `check_canonical(fragment)` passes (frozen E2);
//   4. `ℓ(fragment) = where.end - where.begin` (frozen E2 recomputation);
//   5. the fragment, expanded by the **H3 oracle**, equals `source[where]`
//      byte-for-byte;
//   6. `candidate.verified` is true.
//
// The oracle expansion is the independent evaluator §12.1 requires: H3 shares
// no code with E2 and is linked into this gate only.  Requirement 5 is the one
// that decides "false candidate" — a candidate whose bytes differ anywhere is a
// gate failure, not a dropped proposal.
//
// `structural_union` implements §4.5's coverage union with the same region
// bounds the candidate-set check uses, so coverage and verification agree on
// what "inside the region" means.
#ifndef MARP_V2_E5G_VERIFY_HPP
#define MARP_V2_E5G_VERIFY_HPP

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "e5g_common.hpp"
#include "e5g_oracle.hpp"

#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_term.hpp"
#include "mapr/e5/e5_discover.hpp"

namespace marp::v2::e5g {

// One candidate's verdict, with the first failure named.
struct CandidateVerdict {
    bool ok = false;
    std::string failure;   // empty when ok
};

// The five §12.4 step-4 requirements for one candidate.
[[nodiscard]] CandidateVerdict verify_one_candidate(
    Source& source, const Segment& region, const Candidate& candidate,
    std::vector<std::uint8_t>& scratch);

// Verify every candidate of one discovery result.  Returns the number of
// failures and writes the first reason to `first_failure`.
[[nodiscard]] std::size_t verify_candidate_set(
    Source& source, const std::vector<Segment>& regions,
    const std::vector<Candidate>& candidates, std::string& first_failure);

// §4.5 structural coverage: the size of the union of the `[begin, end)` ranges of
// every candidate whose fragment root is a structural node, plus the exact
// numerator/denominator pair.
struct Coverage {
    u64 covered = 0u;
    u64 total = 0u;
    u64 q24 = 0u;          // floor(covered · 2^24 / total)
    bool meets = false;    // covered · 1000 >= 999 · total
    u64 structural = 0u;   // structural candidates counted
};

[[nodiscard]] Coverage structural_union(const std::vector<Candidate>& candidates,
                                        u64 total);

// The §4.4 candidate key, rendered as one comparable string.  Two runs agree iff
// their key vectors agree; the fragment digest is the E1 SHA-256 of the
// canonical key, so a fragment difference is visible even when the key collides.
[[nodiscard]] std::string candidate_key_text(const Candidate& candidate);

// `fixture <TAB> where <TAB> origin <TAB> family <TAB> fragment sha256 <TAB>
//  witness sha256 <TAB> verdict` for `candidates.tsv` (§12.5).
[[nodiscard]] std::vector<std::string> candidate_row(const std::string& fixture_id,
                                                     const Candidate& candidate);

}  // namespace marp::v2::e5g

#endif  // MARP_V2_E5G_VERIFY_HPP
