#include "ir_transport.hpp"

#include <string_view>

#include "mapr/e2/e2_eval.hpp"
#include "mapr/e3/e3_wire.hpp"
#include "marp/oracle/oracle.hpp"

int main(int argc, char** argv) try {
    using namespace marp::v2;
    if (argc != 2) return 4;
    const std::string_view mode(argv[1]);
    const auto ir = e6g::get_ir(stdin);
    if (!ir.ok()) return 4;
    if (mode == "--size") {
        if (std::fgetc(stdin) != EOF || std::ferror(stdin)) return 4;
        // The only reachable E3 operation in this mode.
        const auto size = encoded_size(ir.value());
        if (!size.ok()) return size.error().code == WireCode::Limit ? 7 : 4;
        const auto bytes = size.value().to_u64_checked();
        return bytes && e6g::put_u64(stdout, *bytes) && std::fflush(stdout) == 0 ? 0 : 3;
    }
    if (mode != "--check") return 4;
    u64 n = 0;
    if (!e6g::get_u64(stdin, n) || n > e6g::transport_cap) return 7;
    std::vector<u8> expected(n);
    if ((n != 0 && std::fread(expected.data(), 1, n, stdin) != n)
        || std::fgetc(stdin) != EOF || std::ferror(stdin)) return 3;
    const auto wire = encode(ir.value());
    if (!wire.ok()) return 4;
    const auto decoded = decode(wire.value());
    if (!decoded.ok()) return 4;
    const auto plain = denote_root(decoded.value(), n);
    if (!plain.ok() || plain.value() != expected) return 6;
    std::vector<u8> oracle;
    marp::oracle::Info info;
    const auto rc = marp::oracle::decode_bytes(wire.value(), oracle, &info);
    if (rc != 0) return rc;
    if (oracle != expected || info.output_sha256 != marp::oracle::sha256_hex(expected)) return 6;
    const auto checked = validate(wire.value());
    if (!checked.ok() || checked.value().output_sha256 != marp::oracle::sha256_bytes(expected)) return 6;
    const auto& canonical = decoded.value();
    // Covered occurrences under a structural node already span its whole
    // output; Concat's child denotations occupy disjoint intervals.
    std::vector<u64> coverage;
    for (const auto& node : canonical.nodes) {
        u64 covered = 0;
        if (node.kind == Kind::Concat) {
            for (const auto child : node.args) covered += coverage[child];
        } else if (node.kind != Kind::Atom && node.kind != Kind::Empty) {
            covered = node.length.to_u64_checked().value();
        }
        coverage.push_back(covered);
    }
    u64 stored_atoms = 0;
    for (const auto& atom : canonical.atoms) stored_atoms += atom.payload.size();
    return e6g::put_u64(stdout, wire.value().size()) && e6g::put_u64(stdout, coverage[canonical.root])
        && e6g::put_u64(stdout, stored_atoms)
        && std::fwrite(wire.value().data(), 1, wire.value().size(), stdout) == wire.value().size()
        && std::fflush(stdout) == 0 ? 0 : 3;
} catch (const std::bad_alloc&) {
    return 7;
} catch (...) {
    return 3;
}
