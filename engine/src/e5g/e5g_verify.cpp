// e5g_verify.cpp — E5-G candidate verification (§12.4 step 4) and §4.5 coverage.

#include "e5g_verify.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_term.hpp"

namespace marp::v2::e5g {
namespace {

const char* origin_name(Origin origin) noexcept {
    switch (origin) {
        case Origin::Grammar: return "Grammar";
        case Origin::Transform: return "Transform";
        case Origin::Generator: return "Generator";
        case Origin::IndexExact: return "IndexExact";
        case Origin::IndexNear: return "IndexNear";
    }
    return "Unknown";
}

}  // namespace

CandidateVerdict verify_one_candidate(Source& source, const Segment& region,
                                      const Candidate& candidate,
                                      std::vector<std::uint8_t>& scratch) {
    CandidateVerdict verdict;

    // (1) Inside the input and inside the region that was searched.
    const BigInt declared = source.size();
    if (candidate.where.begin.compare(BigInt::zero()) < 0 ||
        candidate.where.end.compare(candidate.where.begin) < 0 ||
        candidate.where.end.compare(declared) > 0) {
        verdict.failure = "where outside the input";
        return verdict;
    }
    if (candidate.where.begin.compare(region.begin) < 0 ||
        candidate.where.end.compare(region.end) > 0) {
        verdict.failure = "where outside the searched region";
        return verdict;
    }

    // (2)-(3) Frozen E2 predicates, in the §4.2 order.
    const WfReport wf = check_well_formed_report(candidate.fragment);
    if (!wf.ok()) {
        verdict.failure = std::string("not well formed: ") + wf.constraint;
        return verdict;
    }
    const WfReport canonical = check_canonical(candidate.fragment);
    if (!canonical.ok()) {
        verdict.failure = std::string("not canonical: ") + canonical.constraint;
        return verdict;
    }

    // (4) ℓ(fragment) = where length.
    const auto length_big = candidate.where.end.sub(candidate.where.begin);
    if (!length_big.ok()) {
        verdict.failure = "where length underflow";
        return verdict;
    }
    const auto length = length_big.value().to_u64_checked();
    if (!length.has_value()) {
        verdict.failure = "where length above u64";
        return verdict;
    }
    if (candidate.fragment.total_length != length_big.value()) {
        verdict.failure = "length(fragment) != where length";
        return verdict;
    }

    // (4b) The oracle's own structural length analysis must agree too: a
    // fragment whose stored length is wrong but whose root happens to expand to
    // the right size is still a length failure (§12.6).
    const OracleBinding binding = make_binding(candidate.fragment);
    u64 oracle_total = 0u;
    if (!oracle_length(binding, candidate.fragment.root, oracle_total)) {
        verdict.failure = "oracle length undefined";
        return verdict;
    }
    if (oracle_total != *length) {
        verdict.failure = "oracle length != where length";
        return verdict;
    }

    // (5) H3 expansion equals source[where], byte for byte.
    std::vector<std::uint8_t> expansion;
    std::string error;
    if (!oracle_denote(binding, candidate.fragment.root, *length, expansion, error)) {
        // The bound is `|where|`: a fragment whose denotation is longer than its
        // declared range is a false candidate, not an out-of-memory risk.
        verdict.failure = error;
        return verdict;
    }
    if (expansion.size() != *length) {
        verdict.failure = "oracle expansion length mismatch";
        return verdict;
    }
    if (*length > 0u) {
        scratch.assign(static_cast<std::size_t>(*length), 0u);
        if (source.read(candidate.where.begin,
                        std::span<u8>(scratch.data(), scratch.size())) != MeasureCode::Ok) {
            verdict.failure = "source read failed";
            return verdict;
        }
        if (std::memcmp(scratch.data(), expansion.data(), scratch.size()) != 0) {
            verdict.failure = "H3 expansion differs from source[where]";
            return verdict;
        }
    }

    // (6) The producer's own flag.
    if (!candidate.verified) {
        verdict.failure = "verified flag not set";
        return verdict;
    }

    verdict.ok = true;
    return verdict;
}

std::size_t verify_candidate_set(Source& source, const std::vector<Segment>& regions,
                                 const std::vector<Candidate>& candidates,
                                 std::string& first_failure) {
    std::vector<std::uint8_t> scratch;
    std::size_t failures = 0u;
    for (const Candidate& candidate : candidates) {
        // The region that contains the candidate; §12.4 requires containment, so
        // a candidate must fall inside one of the searched regions (or a union of
        // adjacent ones).  We check containment in the *union* of the regions,
        // which is what the searched set means.
        bool inside = false;
        for (const Segment& region : regions) {
            if (candidate.where.begin.compare(region.begin) >= 0 &&
                candidate.where.end.compare(region.end) <= 0) {
                inside = true;
                break;
            }
        }
        if (!inside) {
            ++failures;
            if (first_failure.empty()) {
                first_failure = "candidate outside every searched region";
            }
            continue;
        }
        const Segment containing = [&] {
            for (const Segment& region : regions) {
                if (candidate.where.begin.compare(region.begin) >= 0 &&
                    candidate.where.end.compare(region.end) <= 0) {
                    return region;
                }
            }
            return regions.front();
        }();
        const CandidateVerdict verdict =
            verify_one_candidate(source, containing, candidate, scratch);
        if (!verdict.ok) {
            ++failures;
            if (first_failure.empty()) first_failure = verdict.failure;
        }
    }
    return failures;
}

Coverage structural_union(const std::vector<Candidate>& candidates, u64 total) {
    Coverage coverage;
    coverage.total = total;

    std::vector<std::pair<u64, u64>> spans;
    spans.reserve(candidates.size());
    for (const Candidate& candidate : candidates) {
        if (!structural_root(candidate)) continue;
        const auto begin = candidate.where.begin.to_u64_checked();
        const auto end = candidate.where.end.to_u64_checked();
        if (!begin.has_value() || !end.has_value() || *end <= *begin) continue;
        spans.emplace_back(*begin, *end);
        ++coverage.structural;
    }
    std::sort(spans.begin(), spans.end());

    u64 cursor = 0u;
    bool started = false;
    for (const auto& [begin, end] : spans) {
        if (!started) {
            coverage.covered = end - begin;
            cursor = end;
            started = true;
            continue;
        }
        if (end <= cursor) continue;
        const u64 from = std::max(begin, cursor);
        coverage.covered += end - from;
        cursor = end;
    }
    if (coverage.covered > total) coverage.covered = total;
    coverage.q24 = coverage_q24(coverage.covered, total);
    coverage.meets = coverage.covered >= coverage_threshold(total);
    return coverage;
}

std::string candidate_key_text(const Candidate& candidate) {
    std::string text;
    text += candidate.where.begin.to_decimal();
    text.push_back(':');
    text += candidate.where.end.to_decimal();
    text.push_back(':');
    text += origin_name(candidate.origin);
    text.push_back(':');
    text += std::to_string(static_cast<unsigned>(candidate.family));
    text.push_back(':');
    text += canonical_key(candidate.fragment, candidate.fragment.root);
    text.push_back(':');
    text += digest_hex(candidate.witness.sha256);
    return text;
}

std::vector<std::string> candidate_row(const std::string& fixture_id,
                                       const Candidate& candidate) {
    std::vector<std::string> row;
    row.push_back(fixture_id);
    row.push_back(candidate.where.begin.to_decimal() + ":" +
                  candidate.where.end.to_decimal());
    row.push_back(candidate.where.end.sub(candidate.where.begin).value().to_decimal());
    row.push_back(origin_name(candidate.origin));
    row.push_back(std::to_string(static_cast<unsigned>(candidate.family)));
    row.push_back(candidate.fragment.root < candidate.fragment.nodes.size()
                      ? kind_name(candidate.fragment.nodes[candidate.fragment.root].kind)
                      : "Unknown");
    row.push_back(sha256_text_hex(canonical_key(candidate.fragment, candidate.fragment.root)));
    row.push_back(digest_hex(candidate.witness.sha256));
    row.push_back(candidate.verified ? "PASS" : "FAIL");
    return row;
}

}  // namespace marp::v2::e5g
