// MARP v2 — E5-G STRUCTURE gate — H3 oracle binding (gate-only).
//
// E5 §12.1 requires an independent evaluator.  H3 (`harness/oracle`) is the
// project's clean-room v2 implementation: it shares no code with `engine/src/e2`
// and includes no `mapr/` header (checked by the `e5-gate.yml` independence job).
//
// The oracle evaluates a *wire-level* `ParsedContainer`, so this header is the
// one piece of translation the gate needs: a structure-only `Ir` →
// `ParsedContainer` bridge.  It copies kind, args, parameters, lengths, and atom
// payloads; it computes no denotation, no length, and no canonical form.  The
// oracle then expands the fragment with its own evaluator and the gate compares
// that expansion byte-for-byte with `source[where]` (E5 §12.4 step 4).
//
// Nothing here is compiled into any E5 library object; it lives in the gate
// binary only, exactly as `engine/src/e2g/e2g_oracle.cpp` does for E2-G.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "oracle_internal.hpp"

#include "mapr/e2/e2_term.hpp"

namespace marp::v2::e5g {

namespace od = marp::oracle::detail;

// Owns the payload bytes of one bound container.  The oracle reads atom payloads
// through a `ByteSource`, which this binding keeps alive.
struct OracleBinding {
    std::shared_ptr<std::vector<std::uint8_t>> payload;
    od::ParsedContainer container;
    std::unique_ptr<od::ByteSource> source;
};

// Bridge: engine `Ir` → oracle `ParsedContainer`, structure only.
[[nodiscard]] OracleBinding make_binding(const Ir& ir);

// Expand `node`'s denotation with the oracle's evaluator.  `false` when the
// oracle rejects the term or the denotation exceeds `max_bytes`.
[[nodiscard]] bool oracle_denote(const OracleBinding& binding, std::uint32_t node,
                                 std::size_t max_bytes, std::vector<std::uint8_t>& out,
                                 std::string& error);

// The oracle's own structural length analysis of `node` (§4.4).
[[nodiscard]] bool oracle_length(const OracleBinding& binding, std::uint32_t node,
                                 std::uint64_t& out);

// The oracle's SHA-256 and CRC-32, used to digest expansions with the
// independent primitive rather than the engine's.
[[nodiscard]] std::array<std::uint8_t, 32> oracle_sha256(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::uint32_t oracle_crc32(std::span<const std::uint8_t> bytes);

}  // namespace marp::v2::e5g
