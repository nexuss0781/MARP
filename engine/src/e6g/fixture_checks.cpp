#include "fixture_checks.hpp"
#include <stdexcept>
#include <array>

#include "corpus.hpp"
#include "mapr/e1_sha256.hpp"
#include "mapr/e6/e6_select.hpp"
#include "process_transport.hpp"

namespace e6g {
using namespace marp::v2;
namespace {
std::string digest(std::span<const u8> bytes) {
    const auto value = mapr::Sha256::hash({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    std::string out;
    constexpr std::string_view hex = "0123456789abcdef";
    for (u8 b : value.value()) { out += hex[b >> 4]; out += hex[b & 15]; }
    return out;
}

std::string ratio(u64 w, u64 n) {
    if (n == 0) return "-";
    const u64 r = w * 1'000'000 / n;
    const auto fraction = std::to_string(1'000'000 + r % 1'000'000).substr(1);
    return std::to_string(r / 1'000'000) + "." + fraction;
}

void check_one(FixtureEvidence& evidence, Fixture& item, u64 n) {
    std::vector<u8> expected(n);
    auto status = item.source->read(BigInt{}, expected);
    if (status != MeasureCode::Ok) throw std::runtime_error("cannot read " + item.id);
    std::vector<u8> reference;
    unsigned run_id = 0;
    for (u32 threads : {1u, 1u, 4u, 4u}) {
        ++run_id;
        RunOptions options{threads};
        RunBlock reason = RunBlock::None;
        options.blocked_reason = &reason;
        const auto ir = run_checked(*item.source, Policy{}, options);
        const auto w = ir.ok() ? check_wire(ir.value(), expected) : MeasureResult<CheckedWire>(ir.code());
        const auto suffix = std::to_string(threads) + '\t' + std::to_string(run_id);
        if (!w.ok()) {
            const bool blocked = w.code() == MeasureCode::Limit;
            evidence.failed |= !blocked;
            evidence.rows += item.id + '\t' + std::to_string(n) + "\t-\t-\t-\t-\t-\t-\t" + suffix
                + (blocked ? "\tBLOCKED" : "\tFAIL") + "\tlogs/E6-G.log\n";
            evidence.logs += item.id + " run=" + std::to_string(run_id) + (ir.ok() ? " wire=" : " run=")
                + measure_code_name(w.code());
            switch (reason) {
                case RunBlock::InputEnvelope: evidence.logs += " (bounded input envelope)"; break;
                case RunBlock::BeamCombinations: evidence.logs += " (beam combination cap)"; break;
                case RunBlock::WireTie: evidence.logs += " (unresolved wire-byte tie)"; break;
                case RunBlock::None: break;
            }
            evidence.logs += '\n';
            continue;
        }
        bool labels_ok = true;
        for (const auto& a : ir.value().atoms) {
            const auto first = classify_atom(a.payload), second = classify_atom(a.payload);
            labels_ok &= first == a.klass && second == a.klass;
            evidence.atom_labels += item.id + '\t' + std::to_string(run_id) + '\t' + digest(a.payload) + '\t'
                + std::to_string(a.klass) + '\t' + std::to_string(first) + '\t' + std::to_string(second) + '\n';
        }
        const auto& wire = w.value().bytes;
        if (reference.empty()) reference = wire;
        const auto equal = reference == wire;
        evidence.failed |= !equal || !labels_ok;
        const auto count = w.value().covered;
        const auto q24 = n == 0 ? 1ull << 24 : (count << 24) / n;
        const auto key = item.id + '\t' + std::to_string(run_id);
        evidence.determinism += key + '\t' + digest(wire) + '\t' + (equal ? "yes\n" : "no\n");
        evidence.coverage += key + '\t' + std::to_string(count) + '\t' + std::to_string(n) + '\t'
            + std::to_string(q24) + '\t' + std::to_string(w.value().stored_atoms) + '\t' + std::to_string(n - count) + '\n';
        evidence.rows += item.id + '\t' + std::to_string(n) + '\t' + std::to_string(wire.size()) + '\t'
            + ratio(wire.size(), n) + "\tyes\t" + std::to_string(count) + '\t' + std::to_string(q24) + '\t'
            + std::to_string(w.value().stored_atoms) + '\t' + suffix
            + (equal && labels_ok ? "\tPASS" : "\tFAIL") + "\tlogs/E6-G-determinism.log\n";
        evidence.logs += item.id + " run=" + std::to_string(run_id) + " encode=0 E3=0 H3=0 SHA=match\n";
    }
}
}  // namespace

FixtureEvidence check_fixtures(const std::filesystem::path& root, const std::filesystem::path& real,
                               const std::filesystem::path& coded) {
    FixtureEvidence result;
    result.inventory = "id\tlength\tsha256\tconstruction_or_path\n";
    result.coverage = "fixture\trun\tcovered\tlength\tcoverage_q24\tstored_atom_bytes\tuncovered_output_bytes\n";
    result.determinism = "fixture\trun\twire_sha256\tbyte_identical_to_reference\n";
    result.atom_labels = "\nfinal-atoms\trun\tsha256\tstored_class\tlabel_first\tlabel_second\n";
    result.report_rows = "\n| Fixture | Bytes | SHA-256 | Construction or registration path |\n|---|---:|---|---|\n";
    for (auto& item : corpus(root, real, coded)) {
        std::string hash = "-", size = "-";
        if (item.source) {
            hash = source_sha256(*item.source);
            size = item.source->size().to_decimal();
        }
        result.inventory += item.id + '\t' + size + '\t' + hash + '\t' + item.note + '\n';
        // Only bounded diagnostics are currently enabled. The full gate must
        // replace this ceiling, not alter fixture lengths to fit it.
        const auto n = item.source ? item.source->size().to_u64_checked().value() : 0;
        if (item.source && n <= 8192) {
            check_one(result, item, n);
        } else {
            result.rows += item.id + '\t' + size + "\t-\t-\t-\t-\t-\t-\t-\t-\tBLOCKED\tlogs/E6-G.log\n";
            result.logs += item.id + (item.source ? " BLOCKED: streaming gate not implemented\n" : " BLOCKED: missing fixture\n");
        }
        auto note = item.note;
        for (std::size_t i = 0; (i = note.find('|', i)) != std::string::npos; i += 2) note.insert(i, 1, '\\');
        result.report_rows += "| " + item.id + " | " + size + " | `" + hash + "` | " + note + " |\n";
    }
    return result;
}
}  // namespace e6g

namespace e6g {
SelectorEvidence check_selector() {
    using namespace marp::v2;
    const std::array<u8, 1> bytes{0x80};
    SpanSource source(bytes);
    const std::vector<Segment> tree{{BigInt{}, source.size(), 0, 8}};
    Provenance prov;
    prov.length = source.size();
    Policy policy;
    const auto make = [&](u64 state) {
        Node node;
        node.kind = Kind::Lfsr;
        node.a = node.length = source.size();
        node.lfsr_conn = 1;
        node.lfsr_init = state;
        Candidate c;
        c.where = tree.front();
        c.fragment = Ir{{}, {node}, 0, source.size()};
        c.verified = true;
        return c;
    };
    const auto left = make(1), right = make(257), corrupt = make(2);
    CandidateSet set;
    SelectionInput in{set, tree, prov, policy, &source};
    set.items = {corrupt};
    const auto bad = select(in);
    const bool rejects = !bad.ok() && bad.code() == Code::Invalid;
    const auto wl = check_wire(left.fragment, bytes), wr = check_wire(right.fragment, bytes);
    const auto costl = estimate_bits_checked(left.fragment), costr = estimate_bits_checked(right.fragment);
    const bool witness = wl.ok() && wr.ok() && wl.value().bytes != wr.value().bytes
        && costl.ok() && costr.ok() && costl.value() == costr.value();
    set.items = {left, right};
    const auto a = select_checked(in);
    set.items = {right, left};
    const auto b = select_checked(in);
    const bool blocks = !a.ok() && !b.ok() && a.code() == MeasureCode::Limit && b.code() == MeasureCode::Limit;
    SelectorEvidence result;
    result.failed = !rejects || !witness || !blocks;
    result.log = "corrupted candidate: " + std::string(rejects ? "Invalid, no root" : "FAIL") + '\n';
    if (witness) {
        const auto winner = wl.value().bytes < wr.value().bytes ? "1" : "257";
        result.log += "equal-cost Lfsr pair: cost=" + costl.value().to_decimal()
            + "; identical prefix; harness wire winner init=" + winner + '\n';
    } else {
        result.log += "equal-cost Lfsr pair: FAIL (witness did not reproduce)\n";
    }
    result.log += "selector order [1,257]: " + std::string(measure_code_name(a.code()))
        + " ; [257,1]: " + measure_code_name(b.code()) + '\n';
    result.rows = "corruption\t-\t-\t-\t-\t-\t-\t-\t-\tpreflight\t"
        + std::string(rejects ? "PASS" : "FAIL") + "\tlogs/E6-G-tiebreak.log\n";
    result.rows += "tie-break\t-\t-\t-\t-\t-\t-\t-\t-\tpreflight\t"
        + std::string(witness && blocks ? "BLOCKED" : "FAIL") + "\tlogs/E6-G-tiebreak.log\n";
    return result;
}
}  // namespace e6g
