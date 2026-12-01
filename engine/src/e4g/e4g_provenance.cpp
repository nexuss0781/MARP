// e4g_provenance.cpp — E4-G provenance checks (§12.4 step 2).
//
// SHA-256 is cross-checked against H3's clean-room primitive; Gear is
// recomputed byte-by-byte from the E1 Gear table. Names and extensions never
// enter the E4 API.

#include <string>
#include <vector>

#include "marp/oracle/oracle.hpp"
#include "e4g_common.hpp"
#include "e4g_corpus.hpp"
#include "e4g_provenance.hpp"

namespace marp::v2::e4g {

void run_provenance_checks(const std::vector<CorpusFixture>& corpus, Evidence& ev, GateLog& log) {
    log.line("E4-G provenance: H3 SHA-256 + independent Gear + seed checks");
    for (const auto& f : corpus) {
        SpanSource src(std::span<const u8>(f.bytes.data(), f.bytes.size()));
        const Policy pol{5};
        const auto got = provenance(src, pol);
        if (!got.ok()) {
            ev.fail("provenance", kCorpus, f.id, f.input_sha256, "ok", measure_code_name(got.code()),
                    "provenance returned error");
            continue;
        }
        const auto& prov = got.value();
        const std::string want_sha = marp::oracle::sha256_hex(
            std::span<const std::uint8_t>(f.bytes.data(), f.bytes.size()));
        const std::string got_sha = digest_hex(prov.sha256);
        const bool sha_ok = got_sha == want_sha && got_sha == f.input_sha256;
        (sha_ok ? ev.pass("provenance.sha256", kCorpus, f.id, f.input_sha256, want_sha, got_sha,
                           "matches H3 and corpus digest")
                : ev.fail("provenance.sha256", kCorpus, f.id, f.input_sha256, want_sha, got_sha,
                           "SHA-256 mismatch"));

        u64 gear = 0;
        for (u8 b : f.bytes) {
            const u64 g = (static_cast<u64>(b) * 0x9E3779B97F4A7C15ull) ^
                          (static_cast<u64>(b) * 0xC2B2AE3D27D4EB4Full);
            gear = (gear << 1u) + g;
        }
        const bool gear_ok = prov.gear == gear;
        (gear_ok ? ev.pass("provenance.gear", kCorpus, f.id, f.input_sha256, hex_u64(gear),
                           hex_u64(prov.gear), "matches independent byte scan")
                 : ev.fail("provenance.gear", kCorpus, f.id, f.input_sha256, hex_u64(gear),
                           hex_u64(prov.gear), "Gear mismatch"));

        const auto seed1 = derive_seed(prov.sha256, pol.effort);
        const auto seed2 = derive_seed(prov.sha256, pol.effort);
        const bool seed_ok = seed1.ok() && seed2.ok() && seed1.value() == seed2.value() &&
                             prov.seed == seed1.value();
        (seed_ok ? ev.pass("provenance.seed", kCorpus, f.id, f.input_sha256,
                           u64_str(seed1.value()), u64_str(prov.seed), "derive_seed reproducible")
                 : ev.fail("provenance.seed", kCorpus, f.id, f.input_sha256, "stable",
                           u64_str(prov.seed), "derive_seed mismatch"));

        const auto length = prov.length.to_u64_checked();
        const bool len_ok = length.has_value() && *length == static_cast<u64>(f.bytes.size());
        (len_ok ? ev.pass("provenance.length", kCorpus, f.id, f.input_sha256,
                          u64_str(static_cast<u64>(f.bytes.size())), u64_str(*length),
                          "exact input length")
                : ev.fail("provenance.length", kCorpus, f.id, f.input_sha256,
                          u64_str(static_cast<u64>(f.bytes.size())),
                          length.has_value() ? u64_str(*length) : "overflow", "length mismatch"));
        log.line("provenance " + f.id + " sha=" + (sha_ok ? "PASS" : "FAIL") +
                 " gear=" + (gear_ok ? "PASS" : "FAIL"));
    }
}

}  // namespace marp::v2::e4g
