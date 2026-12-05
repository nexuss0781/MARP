#include "ir_transport.hpp"

#include <cstdio>
#include <new>

#include "mapr/e3/e3_wire.hpp"

int main() {
    using namespace marp::v2;
    try {
        auto ir = e6g::get_ir(stdin);
        if (!ir.ok()) return std::ferror(stdin) != 0 ? 3 : 4;
        if (std::fgetc(stdin) != EOF || std::ferror(stdin) != 0) return 4;

        // C16's isolated worker has exactly one E3 operation: encoded_size.
        const auto size = encoded_size(ir.value());
        if (!size.ok()) return size.code() == WireCode::Limit ? 7 : 4;
        if (!e6g::put_bigint(stdout, size.value()) || std::fflush(stdout) != 0) return 3;
        return 0;
    } catch (const std::bad_alloc&) {
        return 7;
    } catch (...) {
        return 3;
    }
}
