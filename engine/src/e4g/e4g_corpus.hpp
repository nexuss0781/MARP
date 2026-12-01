// e4g_corpus.hpp — E4-G measurement corpus (MARP2-E4 §12.3).
//
// The corpus is generated deterministically in-process (splitmix64, fixed
// seeds, no clock or ambient randomness). Every fixture is registered with
// its byte length and SHA-256 so `corpus.tsv` can be emitted without reading
// any external file. The corpus totals < 20 MiB.

#ifndef MARP_V2_E4G_CORPUS_HPP
#define MARP_V2_E4G_CORPUS_HPP

#include <cstdint>
#include <string>
#include <vector>

#include "e4g_common.hpp"

namespace marp::v2::e4g {

struct CorpusFixture {
    std::string id;
    std::string kind;
    std::string description;
    u64 seed = 0;
    std::vector<u8> bytes;
    std::string input_sha256;
};

// Build the §12.3 measurement corpus. Seeds are fixed and recorded so the
// corpus is reproducible byte-for-byte.
inline std::vector<CorpusFixture> build_corpus() {
    constexpr std::size_t k1MiB = 1u << 20u;
    std::vector<CorpusFixture> out;
    auto push = [&](std::string id, std::string kind, std::string desc, u64 seed,
                    std::vector<u8> bytes) {
        CorpusFixture f;
        f.id = std::move(id);
        f.kind = std::move(kind);
        f.description = std::move(desc);
        f.seed = seed;
        f.input_sha256 = sha256_hex(bytes);
        f.bytes = std::move(bytes);
        out.push_back(std::move(f));
    };

    // M-CORE (5): empty, one byte, two bytes, and the two byte extrema.
    push("M-CORE-empty", "core", "empty", 0x4D41525045343101ull, zeros(0));
    push("M-CORE-one", "core", "one byte 0x41", 0x4D41525045343102ull,
         std::vector<u8>{0x41u});
    push("M-CORE-two", "core", "two bytes 0x41 0x42", 0x4D41525045343103ull,
         std::vector<u8>{0x41u, 0x42u});
    push("M-CORE-zero", "core", "one byte 0x00", 0x4D41525045343104ull,
         std::vector<u8>{0x00u});
    push("M-CORE-ff", "core", "one byte 0xff", 0x4D41525045343105ull,
         std::vector<u8>{0xFFu});

    // M-EDGE (9): exact lengths from §12.3.
    constexpr std::array<std::size_t, 9> kEdgeLengths = {63u, 64u, 65u, 255u, 256u,
                                                        257u, 4095u, 4096u, 4097u};
    for (std::size_t i = 0; i < kEdgeLengths.size(); ++i) {
        const u64 seed = 0x4D41525045343201ull + static_cast<u64>(i);
        push("M-EDGE-" + std::to_string(kEdgeLengths[i]), "edge",
             "seeded random " + std::to_string(kEdgeLengths[i]), seed,
             splitmix_bytes(kEdgeLengths[i], seed));
    }

    // Single-fixture corpus entries.
    push("M-ZERO", "single", "zeros 1MiB", 0x4D41525045343301ull, zeros(k1MiB));
    push("M-TEXT", "single", "text 1MiB", 0x4D41525045343401ull,
         repeat_block(text_block(64u * 1024u, 0x4D41525045343401ull), k1MiB));
    push("M-TILE", "single", "tile 4096 1MiB", 0x4D41525045343501ull,
         repeat_block(splitmix_bytes(4096, 0x4D41525045343501ull), k1MiB));
    push("M-TILE+1", "single", "tile 4097 1MiB", 0x4D41525045343601ull,
         repeat_block(splitmix_bytes(4097, 0x4D41525045343601ull), k1MiB));
    push("M-GRAD", "single", "ramp 1MiB", 0x4D41525045343701ull, ramp(k1MiB, 0u, 1u));
    push("M-COUNT", "single", "ramp step3 1MiB", 0x4D41525045343801ull, ramp(k1MiB, 5u, 3u));
    push("M-LFSR", "single", "lfsr8 1MiB", 0x4D41525045343901ull, lfsr_bytes(k1MiB, 8u));
    push("M-RAND", "single", "random 1MiB", 0x4D41525045344001ull,
         splitmix_bytes(k1MiB, 0x4D41525045344001ull));

    // M-NEAR: 1MiB with 10 x 100KiB blocks, 1% mutated.
    {
        const auto base = splitmix_bytes(100u * 1024u, 0x4D41525045344101ull);
        std::vector<u8> near;
        near.reserve(k1MiB);
        for (std::size_t block = 0; block < 10u; ++block) {
            const std::size_t begin = near.size();
            near.insert(near.end(), base.begin(), base.end());
            for (std::size_t i = 0; i < 100u * 1024u; i += 100u) {
                near[begin + i] = static_cast<u8>(near[begin + i] ^ 0xFFu);
            }
        }
        push("M-NEAR", "single", "10 x 100KiB near duplicates, 1pct mutation",
             0x4D41525045344101ull, std::move(near));
    }

    // M-MIX: 5MiB zeros||text||grad||count||rand.
    {
        std::vector<u8> mix;
        mix.reserve(5 * k1MiB);
        const auto z = zeros(k1MiB);
        mix.insert(mix.end(), z.begin(), z.end());
        const auto t = repeat_block(text_block(64u * 1024u, 0x4D41525045344201ull), k1MiB);
        mix.insert(mix.end(), t.begin(), t.end());
        const auto g = ramp(k1MiB, 0u, 1u);
        mix.insert(mix.end(), g.begin(), g.end());
        const auto c = ramp(k1MiB, 5u, 3u);
        mix.insert(mix.end(), c.begin(), c.end());
        const auto r = splitmix_bytes(k1MiB, 0x4D41525045344205ull);
        mix.insert(mix.end(), r.begin(), r.end());
        push("M-MIX", "single", "mix 5MiB", 0x4D41525045344201ull, std::move(mix));
    }

    // M-CHANGE: 256KiB zeros || 256KiB random || 256KiB zeros || 256KiB counter.
    {
        std::vector<u8> ch;
        ch.reserve(k1MiB);
        const auto z1 = zeros(256u * 1024u);
        ch.insert(ch.end(), z1.begin(), z1.end());
        const auto r = splitmix_bytes(256u * 1024u, 0x4D41525045344302ull);
        ch.insert(ch.end(), r.begin(), r.end());
        const auto z2 = zeros(256u * 1024u);
        ch.insert(ch.end(), z2.begin(), z2.end());
        const auto c = ramp(256u * 1024u, 0u, 1u);
        ch.insert(ch.end(), c.begin(), c.end());
        push("M-CHANGE", "single", "change 1MiB", 0x4D41525045344301ull, std::move(ch));
    }

    // M-TRANSPOSE: transpose a seeded 1KiB x 1KiB byte matrix.
    {
        const auto matrix = splitmix_bytes(k1MiB, 0x4D41525045344401ull);
        std::vector<u8> tr(k1MiB);
        constexpr std::size_t kDim = 1024u;
        for (std::size_t row = 0; row < kDim; ++row) {
            for (std::size_t col = 0; col < kDim; ++col) {
                tr[row * kDim + col] = matrix[col * kDim + row];
            }
        }
        push("M-TRANSPOSE", "single", "transpose 1KiB x 1KiB", 0x4D41525045344401ull,
             std::move(tr));
    }

    // M-BITPLANE: 1MiB with plane p fraction (p+1)/16.
    {
        std::vector<u8> bp(k1MiB);
        for (std::size_t i = 0; i < k1MiB; ++i) {
            u8 v = 0;
            for (unsigned p = 0; p < 8u; ++p) {
                if ((i % 16u) < static_cast<std::size_t>(p + 1u)) {
                    v = static_cast<u8>(v | static_cast<u8>(1u << p));
                }
            }
            bp[i] = v;
        }
        push("M-BITPLANE", "single", "bitplane 1MiB", 0x4D41525045344501ull, std::move(bp));
    }

    // M-KAT: 14 ilog2_q24 known-answer values (as byte fixtures).
    {
        std::vector<u8> kat;
        const u64 values[] = {1ull, 2ull, 3ull, 4ull, 7ull, 8ull, 255ull, 256ull, 257ull,
                              1023ull, 1024ull, 1025ull, 1ull << 20u, (1ull << 32u) - 1ull};
        for (u64 v : values) {
            for (int k = 0; k < 8; ++k) {
                kat.push_back(static_cast<u8>((v >> (8u * static_cast<unsigned>(k))) & 0xFFu));
            }
        }
        push("M-KAT", "kat", "ilog2 kat 14", 0x4D41525045344601ull, std::move(kat));
    }

    // M-NAME is the same 256KiB slice of M-CHANGE under four names/extensions
    // plus a symlink. The runtime name experiment materialises those paths.
    {
        const auto it = std::find_if(out.begin(), out.end(), [](const CorpusFixture& f) {
            return f.id == "M-CHANGE";
        });
        std::vector<u8> name_bytes(it->bytes.begin(), it->bytes.begin() + 256u * 1024u);
        push("M-NAME", "name", "M-CHANGE prefix 256KiB", 0x4D41525045344701ull,
             std::move(name_bytes));
    }

    return out;
}

// Corpus TSV schema (E2/E3 style):
//   corpus,fixture,kind,length,seed,input_sha256,description
inline bool write_corpus_tsv(const std::filesystem::path& path,
                             const std::vector<CorpusFixture>& corpus) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    const auto tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
        out << "corpus\tfixture\tkind\tlength\tseed\tinput_sha256\tdescription\n";
        for (const auto& f : corpus) {
            out << kCorpus << '\t' << f.id << '\t' << f.kind << '\t' << f.bytes.size() << '\t'
                << hex_u64(f.seed) << '\t' << f.input_sha256 << '\t' << f.description << '\n';
        }
        out.flush();
        if (!out) {
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    return !ec;
}

}  // namespace marp::v2::e4g

#endif  // MARP_V2_E4G_CORPUS_HPP
