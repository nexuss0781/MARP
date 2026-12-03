// MARP v2 — E5 STRUCTURE — C12 GRAMMAR (implementation).
//
// Byte-token and bit-plane Re-Pair induction, deterministic pair selection,
// exact desugaring into E2 `Concat`/`Repeat`/shared DAG structure, and exact
// verification against a fresh source read.
//
// Spec readings (narrow, recorded in REPORT/E5/C12-GRAMMAR-REPORT.md):
//
//   R1  Pair order is `(count desc, pair lex asc)`.  A pair is ordered by its
//       two token ids: byte tokens are 0..255, rule symbols are 256+ in
//       creation order.  This is the lexicographic order of the token alphabet
//       and is independent of hash tables and discovery order.
//   R2  `grammar_tokens` charges one unit per rule symbol written by a
//       replacement pass.  A pass is sized before it starts, so exhaustion can
//       never leave a half-applied rule.  The input tokens themselves are not
//       charged; the ledger bounds induction work, not the source length.
//   R3  Candidates are emitted for rules that survive in the final token
//       sequence, at each final occurrence.  The first occurrence of a rule is
//       family 0 (byte Re-Pair); a later occurrence of the same rule is family
//       2 (shared phrase).  Intermediate rules remain shared structure inside
//       those fragments through DAG interning.
//   R4  A rule whose expansion has exact period p < L is desugared as
//       `Repeat(child, L/p, L%p)`.  The child is the existing left/right
//       subterm when it is the period, otherwise an atom/concat of the period
//       bytes.  This keeps the candidate structural and canonical.
//   R5  Bit planes are a proposal source only.  They are expressible in v2
//       exactly when all eight plane grammars have the same structural shape
//       (literals excepted, since their bit values form the source bytes).
//       The shape is then lifted position-wise to bytes; anything else is
//       discarded with a structural reason and never approximated.
//   R6  `est_bits` is zero.  E5 does not define an estimator and C12 must not
//       invent a size claim.
//   R7  `Draft.begin` is an absolute byte offset in the enclosing `Source`.
//       `repair` operates on the segment's 0-based byte slice, and `induce_impl`
//       translates each final occurrence offset once by `segment.begin` (with
//       checked `u64` arithmetic, returning `Limit` if unrepresentable) before
//       `verify_candidate` reads, compares, and populates `where` and `witness`.

#include "mapr/e5/e5_grammar.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e2/e2_dag.hpp"
#include "mapr/e2/e2_eval.hpp"
#include "mapr/e2/e2_term.hpp"

namespace marp::v2 {
namespace {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

constexpr u32 kNone = 0xFFFF'FFFFu;
constexpr u32 kRuleBase = 256u;
constexpr u64 kPairThreshold = 3u;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

struct ByteView {
    const std::vector<u8>* bytes = nullptr;
    u64 begin = 0;
    u64 length = 0;

    [[nodiscard]] const u8* data() const {
        return bytes->data() + static_cast<std::size_t>(begin);
    }
    [[nodiscard]] bool equals(const ByteView& other) const {
        if (length != other.length) return false;
        if (length == 0u) return true;
        for (u64 i = 0; i < length; ++i) {
            if ((*bytes)[static_cast<std::size_t>(begin + i)] !=
                (*other.bytes)[static_cast<std::size_t>(other.begin + i)]) {
                return false;
            }
        }
        return true;
    }
};

[[nodiscard]] std::array<u8, 32> digest_bytes(const u8* data, std::size_t size) {
    const std::string_view view(reinterpret_cast<const char*>(data), size);
    const auto hashed = mapr::Sha256::hash(view);
    if (!hashed.ok()) return {};
    return hashed.value();
}

[[nodiscard]] bool less_bytes(const std::array<u8, 32>& a,
                              const std::array<u8, 32>& b) noexcept {
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return false;
}

// Exact minimal period via the prefix function.  `p` is the smallest period of
// the whole string; it need not divide `n` (e.g. "ababa" has p=2, q=2, r=1).
struct Period {
    u64 p = 0;
    u64 q = 0;
    u64 r = 0;
};

[[nodiscard]] Period minimal_period(const u8* data, u64 n) {
    Period out;
    if (n == 0u) return out;
    std::vector<u64> pi(static_cast<std::size_t>(n), 0u);
    for (u64 i = 1; i < n; ++i) {
        u64 j = pi[static_cast<std::size_t>(i - 1u)];
        while (j > 0u && data[i] != data[j]) j = pi[static_cast<std::size_t>(j - 1u)];
        if (data[i] == data[j]) ++j;
        pi[static_cast<std::size_t>(i)] = j;
    }
    const u64 p = n - pi[static_cast<std::size_t>(n - 1u)];
    out.p = p;
    out.q = n / p;
    out.r = n % p;
    return out;
}

// ---------------------------------------------------------------------------
// Re-Pair over one token sequence
// ---------------------------------------------------------------------------

struct Symbol {
    u32 id = 0;
    bool literal = true;
    u8 byte = 0;
    u32 left = kNone;
    u32 right = kNone;
    u64 length = 0;
};

struct SeqNode {
    u32 sym = 0;
    u32 prev = kNone;
    u32 next = kNone;
    bool alive = true;
};

struct Rule {
    u32 left = kNone;
    u32 right = kNone;
};

struct RepairResult {
    std::vector<Symbol> symbols;   // 0..255 literals, then rules
    std::vector<Rule> rules;
    std::vector<u32> final_symbols;
    std::vector<u64> final_offsets;
    u64 rules_used = 0;
    u64 tokens_used = 0;
    bool budget_exhausted = false;
    bool token_limited = false;    // a pass had too few token units
};

using Pair = std::pair<u32, u32>;
using Rank = std::pair<u64, Pair>;

struct RankLess {
    bool operator()(const Rank& a, const Rank& b) const noexcept {
        if (a.first != b.first) return a.first > b.first;  // count desc
        return a.second < b.second;                        // pair lex asc
    }
};

// `tokens` is the literal alphabet (byte values or bit values).  `budget` is
// consumed in place; the caller decides how the shared ledger is partitioned.
RepairResult repair(const std::vector<u8>& tokens,
                    u64& rule_budget,
                    u64& token_budget) {
    RepairResult result;
    result.symbols.resize(kRuleBase);
    for (u32 i = 0; i < kRuleBase; ++i) {
        result.symbols[i].id = i;
        result.symbols[i].literal = true;
        result.symbols[i].byte = static_cast<u8>(i);
        result.symbols[i].length = 1u;
    }

    const u64 n = static_cast<u64>(tokens.size());
    if (n < 2u) {
        if (n == 1u) {
            result.final_symbols.push_back(tokens[0]);
            result.final_offsets.push_back(0u);
        }
        return result;
    }

    std::vector<SeqNode> nodes(static_cast<std::size_t>(n));
    nodes.reserve(static_cast<std::size_t>(n) * 2u + 16u);
    for (u64 i = 0; i < n; ++i) {
        nodes[static_cast<std::size_t>(i)].sym = tokens[static_cast<std::size_t>(i)];
        nodes[static_cast<std::size_t>(i)].prev =
            (i == 0u) ? kNone : static_cast<u32>(i - 1u);
        nodes[static_cast<std::size_t>(i)].next =
            (i + 1u == n) ? kNone : static_cast<u32>(i + 1u);
    }
    u32 head = 0u;

    std::map<Pair, u64> counts;
    std::map<Pair, std::set<u32>> occurrences;
    for (u64 i = 0; i + 1u < n; ++i) {
        const Pair p{tokens[static_cast<std::size_t>(i)],
                     tokens[static_cast<std::size_t>(i + 1u)]};
        ++counts[p];
        occurrences[p].insert(static_cast<u32>(i));
    }
    std::set<Rank, RankLess> ranking;
    for (const auto& [p, count] : counts) ranking.insert(Rank{count, p});

    auto remove_occurrence = [&](const Pair& p, u32 left) {
        auto cit = counts.find(p);
        if (cit == counts.end()) return;
        ranking.erase(Rank{cit->second, p});
        if (cit->second > 0u) --cit->second;
        if (cit->second == 0u) {
            counts.erase(cit);
            occurrences.erase(p);
        } else {
            ranking.insert(Rank{cit->second, p});
            auto oit = occurrences.find(p);
            if (oit != occurrences.end()) oit->second.erase(left);
        }
    };
    auto add_occurrence = [&](const Pair& p, u32 left) {
        auto [it, inserted] = counts.emplace(p, 0u);
        if (!inserted) ranking.erase(Rank{it->second, p});
        ++it->second;
        ranking.insert(Rank{it->second, p});
        occurrences[p].insert(left);
    };

    while (!ranking.empty()) {
        const Rank top = *ranking.begin();
        if (top.first < kPairThreshold) break;
        const Pair pair = top.second;
        const u32 left_sym = pair.first;
        const u32 right_sym = pair.second;

        // Size the pass before touching anything: exhaustion must not leave a
        // partially applied rule (E5-I9).
        u64 replacements = 0;
        {
            u32 consumed = kNone;
            auto oit = occurrences.find(pair);
            if (oit != occurrences.end()) {
                for (const u32 i : oit->second) {
                    if (i == consumed) continue;
                    const SeqNode& left = nodes[i];
                    if (!left.alive || left.sym != left_sym) continue;
                    const u32 j = left.next;
                    if (j == kNone) continue;
                    const SeqNode& right = nodes[j];
                    if (!right.alive || right.sym != right_sym) continue;
                    ++replacements;
                    consumed = j;
                }
            }
        }
        if (replacements == 0u) break;  // defensive: counts and list disagree
        if (rule_budget == 0u || token_budget < replacements) {
            result.budget_exhausted = true;
            result.token_limited = token_budget < replacements;
            break;
        }
        --rule_budget;
        token_budget -= replacements;
        result.rules_used += 1u;
        result.tokens_used += replacements;

        const u32 new_id = kRuleBase + static_cast<u32>(result.rules.size());
        Symbol symbol;
        symbol.id = new_id;
        symbol.literal = false;
        symbol.left = left_sym;
        symbol.right = right_sym;
        const u64 left_len = result.symbols[left_sym].length;
        const u64 right_len = result.symbols[right_sym].length;
        symbol.length = (left_len > ~u64{0} - right_len) ? ~u64{0} : left_len + right_len;
        result.symbols.push_back(symbol);
        result.rules.push_back(Rule{left_sym, right_sym});

        std::vector<u32> positions;
        {
            auto oit = occurrences.find(pair);
            if (oit != occurrences.end()) {
                positions.assign(oit->second.begin(), oit->second.end());
            }
        }
        u32 consumed = kNone;
        for (const u32 i : positions) {
            if (i == consumed) continue;
            SeqNode& left = nodes[i];
            if (!left.alive || left.sym != left_sym) continue;
            const u32 j = left.next;
            if (j == kNone) continue;
            SeqNode& right = nodes[j];
            if (!right.alive || right.sym != right_sym) continue;

            const u32 prev = left.prev;
            const u32 next = right.next;

            if (prev != kNone) {
                remove_occurrence(Pair{nodes[prev].sym, left_sym}, prev);
            }
            remove_occurrence(pair, i);
            if (next != kNone) {
                remove_occurrence(Pair{right_sym, nodes[next].sym}, j);
            }

            const u32 fresh = static_cast<u32>(nodes.size());
            SeqNode replacement;
            replacement.sym = new_id;
            replacement.prev = prev;
            replacement.next = next;
            replacement.alive = true;
            nodes.push_back(replacement);
            // Reacquire every reference after the push: the vector may have
            // reallocated, and holding references across it is UB (caught by
            // ASan in development).
            if (prev != kNone) nodes[prev].next = fresh;
            if (next != kNone) nodes[next].prev = fresh;
            if (head == i) head = fresh;
            nodes[i].alive = false;
            nodes[j].alive = false;
            consumed = j;

            if (prev != kNone) add_occurrence(Pair{nodes[prev].sym, new_id}, prev);
            if (next != kNone) add_occurrence(Pair{new_id, nodes[next].sym}, fresh);
        }
    }

    u64 offset = 0;
    for (u32 i = head;;) {
        if (i == kNone) break;
        const SeqNode& node = nodes[i];
        if (!node.alive) break;  // defensive: head is always alive
        result.final_symbols.push_back(node.sym);
        result.final_offsets.push_back(offset);
        offset += result.symbols[node.sym].length;
        if (node.next == kNone) break;
        i = node.next;
    }
    return result;
}

// ---------------------------------------------------------------------------
// Fragment construction (E2 Dag + canonicalisation)
// ---------------------------------------------------------------------------

struct Shape {
    bool literal_only = true;
    u32 left = kNone;
    u32 right = kNone;
    u64 length = 1;
};

class FragmentBuilder {
public:
    explicit FragmentBuilder(const std::vector<u8>& source) : source_(source) {}

    // Byte-token rule occurrence at `start`.  The memo key includes the
    // occurrence offset: literal payloads at different offsets are different
    // atoms; structurally identical subterms are still interned by `Dag`.
    u32 rule(u32 sym, u64 start, const std::vector<Symbol>& symbols,
             const std::vector<Rule>& rules) {
        const auto memo_key = std::make_pair(sym, start);
        auto memo_it = memo_.find(memo_key);
        if (memo_it != memo_.end()) return memo_it->second;
        const Symbol& symbol = symbols[sym];
        const Rule& rule_body = rules[sym - kRuleBase];
        const u64 left_len = symbols[rule_body.left].length;
        const u64 right_len = symbols[rule_body.right].length;
        const u64 total = symbol.length;

        // R4: prefer an exact repetition of the whole expansion.
        const Period period = minimal_period(source_.data() + start, total);
        if (period.q >= 2u) {
            u32 child = kNone;
            if (period.p == left_len) {
                child = symbol_node(rule_body.left, start, symbols, rules);
            } else if (period.p == right_len) {
                child = symbol_node(rule_body.right, start + left_len, symbols, rules);
            }
            if (child == kNone) child = bytes_node(start, period.p);
            Node repeat;
            repeat.kind = Kind::Repeat;
            repeat.args = {child};
            repeat.a = BigInt(period.q);
            repeat.b = BigInt(period.r);
            const auto added = dag_.add_node(repeat);
            if (!added.ok()) return kNone;
            memo_.emplace(memo_key, added.value());
            return added.value();
        }

        u32 node = kNone;
        if (rule_body.left < kRuleBase && rule_body.right < kRuleBase) {
            node = bytes_node(start, total);
        } else if (rule_body.left < kRuleBase) {
            const u32 left = bytes_node(start, left_len);
            const u32 right = symbol_node(rule_body.right, start + left_len,
                                           symbols, rules);
            node = concat(left, right);
        } else if (rule_body.right < kRuleBase) {
            const u32 left = symbol_node(rule_body.left, start, symbols, rules);
            const u32 right = bytes_node(start + left_len, right_len);
            node = concat(left, right);
        } else {
            const u32 left = symbol_node(rule_body.left, start, symbols, rules);
            const u32 right = symbol_node(rule_body.right, start + left_len,
                                           symbols, rules);
            node = concat(left, right);
        }
        if (node == kNone) return kNone;
        memo_.emplace(memo_key, node);
        return node;
    }

    // Bit-plane aligned shape occurrence at `start`.
    u32 shape(u32 shape_id, u64 start, const std::vector<Shape>& shapes) {
        const auto memo_key = std::make_pair(shape_id, start);
        auto memo_it = shape_memo_.find(memo_key);
        if (memo_it != shape_memo_.end()) return memo_it->second;
        const Shape& s = shapes[shape_id];
        u32 node = kNone;
        if (s.literal_only) {
            node = bytes_node(start, s.length);
        } else {
            const u32 left = shape(s.left, start, shapes);
            const u32 right = shape(s.right, start + shapes[s.left].length, shapes);
            if (left == kNone || right == kNone) return kNone;
            const u64 half = shapes[s.left].length;
            bool identical = s.left == s.right;
            if (identical) {
                for (u64 i = 0; i < half; ++i) {
                    if (source_[static_cast<std::size_t>(start + i)] !=
                        source_[static_cast<std::size_t>(start + half + i)]) {
                        identical = false;
                        break;
                    }
                }
            }
            if (identical) {
                Node repeat;
                repeat.kind = Kind::Repeat;
                repeat.args = {left};
                repeat.a = BigInt(2u);
                repeat.b = BigInt(0u);
                const auto added = dag_.add_node(repeat);
                if (!added.ok()) return kNone;
                node = added.value();
            } else {
                node = concat(left, right);
            }
        }
        if (node == kNone) return kNone;
        shape_memo_.emplace(memo_key, node);
        return node;
    }

    Result<Ir> finish(u32 root) {
        return std::move(dag_).finish(root);
    }

private:
    u32 symbol_node(u32 sym, u64 start, const std::vector<Symbol>& symbols,
                    const std::vector<Rule>& rules) {
        if (sym < kRuleBase) return bytes_node(start, 1u);
        return rule(sym, start, symbols, rules);
    }

    u32 bytes_node(u64 start, u64 length) {
        if (length == 0u) return kNone;
        const u64 first = std::min<u64>(length, kAtomMax);
        const auto atom = dag_.add_atom(std::span<const u8>(
            source_.data() + static_cast<std::size_t>(start),
            static_cast<std::size_t>(first)));
        if (!atom.ok()) return kNone;
        Node node;
        node.kind = Kind::Atom;
        node.a = BigInt(static_cast<u64>(atom.value()));
        const auto first_node = dag_.add_node(node);
        if (!first_node.ok()) return kNone;
        if (length <= kAtomMax) return first_node.value();

        std::vector<u32> children{first_node.value()};
        u64 offset = first;
        while (offset < length) {
            const u64 take = std::min<u64>(length - offset, kAtomMax);
            const auto next_atom = dag_.add_atom(std::span<const u8>(
                source_.data() + static_cast<std::size_t>(start + offset),
                static_cast<std::size_t>(take)));
            if (!next_atom.ok()) return kNone;
            Node next;
            next.kind = Kind::Atom;
            next.a = BigInt(static_cast<u64>(next_atom.value()));
            const auto next_node = dag_.add_node(next);
            if (!next_node.ok()) return kNone;
            children.push_back(next_node.value());
            offset += take;
        }
        Node cat;
        cat.kind = Kind::Concat;
        cat.args = std::move(children);
        const auto added = dag_.add_node(cat);
        return added.ok() ? added.value() : kNone;
    }

    u32 concat(u32 left, u32 right) {
        if (left == kNone || right == kNone) return kNone;
        Node cat;
        cat.kind = Kind::Concat;
        cat.args = {left, right};
        const auto added = dag_.add_node(cat);
        return added.ok() ? added.value() : kNone;
    }

    const std::vector<u8>& source_;
    Dag dag_;
    std::map<std::pair<u32, u64>, u32> memo_;
    std::map<std::pair<u32, u64>, u32> shape_memo_;
};

// ---------------------------------------------------------------------------
// Verification (E5 §4.2, §5.5)
// ---------------------------------------------------------------------------

class CompareSink final : public Sink {
public:
    CompareSink(Source& source, u64 begin, u64 length)
        : source_(source), begin_(begin), length_(length) {}

    Status write(std::span<const u8> bytes) override {
        if (failed_) return Code::Invalid;
        if (bytes.size() > length_ - offset_) {
            failed_ = true;
            return Code::Invalid;
        }
        if (bytes.size() > buffer_.size()) buffer_.resize(bytes.size());
        const std::span<u8> dst(buffer_.data(), bytes.size());
        if (!bytes.empty()) {
            const MeasureCode rc =
                source_.read(BigInt(begin_ + offset_), dst);
            if (rc != MeasureCode::Ok) {
                failed_ = true;
                return Code::Invalid;
            }
        }
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            if (bytes[i] != buffer_[i]) {
                failed_ = true;
                return Code::Invalid;
            }
        }
        offset_ += bytes.size();
        return Status{};
    }

    [[nodiscard]] bool ok() const noexcept { return !failed_ && offset_ == length_; }

private:
    Source& source_;
    u64 begin_ = 0;
    u64 length_ = 0;
    u64 offset_ = 0;
    bool failed_ = false;
    std::vector<u8> buffer_;
};

// Candidate occurrence before exact verification.  `begin` is an absolute byte
// offset in `source` (already translated by `segment.begin` in `induce_impl`).
struct Draft {
    u64 begin = 0;
    u64 length = 0;
    Origin origin = Origin::Grammar;
    u8 family = 0;
    u32 rule = kNone;
    u32 shape = kNone;
    u64 param = 0;
};

[[nodiscard]] bool verify_candidate(Source& source,
                                    const Segment& segment,
                                    const Draft& draft,
                                    const std::vector<Symbol>& symbols,
                                    const std::vector<Rule>& rules,
                                    const std::vector<Shape>& shapes,
                                    Candidate& out) {
    if (draft.length > ~u64{0} - draft.begin) return false;
    const BigInt where_begin(draft.begin);
    const BigInt where_end(draft.begin + draft.length);
    if (where_begin.compare(segment.begin) < 0 ||
        where_end.compare(segment.end) > 0) {
        return false;
    }

    std::vector<u8> source_bytes;
    source_bytes.resize(static_cast<std::size_t>(draft.length));
    if (draft.length > 0u) {
        const MeasureCode rc = source.read(where_begin,
                                           std::span<u8>(source_bytes.data(),
                                                         source_bytes.size()));
        if (rc != MeasureCode::Ok) return false;
    }

    FragmentBuilder builder(source_bytes);
    u32 root = kNone;
    if (draft.origin == Origin::Grammar && draft.family == 1u) {
        root = builder.shape(draft.shape, 0u, shapes);
    } else {
        // `source_bytes` is exactly the candidate occurrence, so construction
        // starts at local offset 0 even when `where.begin` is later in the
        // enclosing source.
        root = builder.rule(draft.rule, 0u, symbols, rules);
    }
    if (root == kNone) return false;
    auto fragment = builder.finish(root);
    if (!fragment.ok()) return false;
    Ir ir = std::move(fragment).value();

    // The desugared term is normalised by E2 before the canonicality check, so
    // e.g. a rule of two literal atoms becomes the canonical merged Atom and a
    // repeated child keeps its canonical `Repeat` shape.
    auto canonical = canon(ir);
    if (!canonical.ok()) return false;
    ir = std::move(canonical).value();
    const std::array<u8, 32> witness_digest = digest_bytes(
        source_bytes.data(), static_cast<std::size_t>(draft.length));

    if (!check_well_formed(ir).ok()) return false;
    if (!check_canonical(ir).ok()) return false;
    if (ir.total_length != BigInt(draft.length)) return false;

    // The construction buffer is no longer needed; the final comparison uses
    // a fresh streaming read of the declared source range (E5 §5.5, §11).
    source_bytes.clear();
    source_bytes.shrink_to_fit();
    CompareSink sink(source, draft.begin, draft.length);
    if (!eval_stream(ir, sink).ok()) return false;
    if (!sink.ok()) return false;

    Candidate candidate;
    candidate.where = segment;
    candidate.where.begin = where_begin;
    candidate.where.end = where_end;
    candidate.fragment = std::move(ir);
    candidate.origin = draft.origin;
    candidate.family = draft.family;
    candidate.witness.a_begin = where_begin;
    candidate.witness.b_begin = where_begin;
    candidate.witness.len = BigInt(draft.length);
    candidate.witness.morph = 0u;
    candidate.witness.param = static_cast<u32>(draft.param);
    candidate.witness.sha256 = witness_digest;
    candidate.verified = true;
    candidate.est_bits = 0u;
    out = std::move(candidate);
    return true;
}

[[nodiscard]] bool candidate_less(const Candidate& a, const Candidate& b) {
    if (a.where.begin != b.where.begin) return a.where.begin < b.where.begin;
    if (a.where.end != b.where.end) return a.where.end < b.where.end;
    if (a.origin != b.origin) {
        return static_cast<u8>(a.origin) < static_cast<u8>(b.origin);
    }
    if (a.family != b.family) return a.family < b.family;
    const std::string ka = canonical_key(a.fragment, a.fragment.root);
    const std::string kb = canonical_key(b.fragment, b.fragment.root);
    if (ka != kb) return ka < kb;
    return less_bytes(a.witness.sha256, b.witness.sha256);
}

[[nodiscard]] bool candidate_same_key(const Candidate& a, const Candidate& b) {
    return a.where.begin == b.where.begin && a.where.end == b.where.end &&
           a.origin == b.origin && a.family == b.family &&
           canonical_key(a.fragment, a.fragment.root) ==
               canonical_key(b.fragment, b.fragment.root) &&
           a.witness.sha256 == b.witness.sha256;
}

// ---------------------------------------------------------------------------
// Bit-plane shape interning
// ---------------------------------------------------------------------------

class ShapeTable {
public:
    ShapeTable() {
        Shape literal;
        literal.literal_only = true;
        literal.left = kNone;
        literal.right = kNone;
        literal.length = 1u;
        shapes_.push_back(literal);
    }

    u32 symbol_shape(u32 sym, const std::vector<Symbol>& symbols,
                     const std::vector<Rule>& rules, std::vector<u32>& memo) {
        if (sym < kRuleBase) return 0u;
        if (memo[sym] != kNone) return memo[sym];
        const Rule& body = rules[sym - kRuleBase];
        const u32 left = symbol_shape(body.left, symbols, rules, memo);
        const u32 right = symbol_shape(body.right, symbols, rules, memo);
        const auto key = std::make_pair(left, right);
        auto it = intern_.find(key);
        if (it != intern_.end()) {
            memo[sym] = it->second;
            return it->second;
        }
        Shape shape;
        // A rule is a structural node even when all of its leaves are literal
        // shapes; canonicalisation below merges the adjacent literal atoms and
        // preserves any repetition that is actually present.
        shape.literal_only = false;
        shape.left = left;
        shape.right = right;
        shape.length = shapes_[left].length + shapes_[right].length;
        const u32 id = static_cast<u32>(shapes_.size());
        shapes_.push_back(shape);
        intern_.emplace(key, id);
        memo[sym] = id;
        return id;
    }

    [[nodiscard]] const std::vector<Shape>& shapes() const noexcept { return shapes_; }

private:
    std::vector<Shape> shapes_;
    std::map<std::pair<u32, u32>, u32> intern_;
};

// ---------------------------------------------------------------------------
// Main C12 pass
// ---------------------------------------------------------------------------

E5Result<std::vector<Candidate>> induce_impl(Source& source,
                                             const Segment& segment,
                                             const Budget& budget,
                                             GrammarStats& stats) {
    stats = GrammarStats{};

    if (segment.begin.compare(BigInt::zero()) < 0 ||
        segment.end.compare(segment.begin) < 0) {
        return MeasureCode::Invalid;
    }
    const BigInt declared = source.size();
    if (segment.end.compare(declared) > 0) return MeasureCode::Invalid;
    const auto segment_begin = segment.begin.to_u64_checked();
    if (!segment_begin.has_value()) return MeasureCode::Limit;
    const auto length_u64 = segment.end.sub(segment.begin);
    if (!length_u64.ok()) return MeasureCode::Invalid;
    const auto length = length_u64.value().to_u64_checked();
    if (!length.has_value()) return MeasureCode::Limit;
    if (*length > ~u64{0} - *segment_begin) return MeasureCode::Limit;

    std::vector<u8> bytes(static_cast<std::size_t>(*length));
    if (*length > 0u) {
        const MeasureCode rc = source.read(segment.begin,
                                           std::span<u8>(bytes.data(), bytes.size()));
        if (rc != MeasureCode::Ok) return MeasureCode::Io;
    }

    u64 rule_budget = budget.grammar_rules;
    u64 token_budget = budget.grammar_tokens;

    // --- Byte-token induction ------------------------------------------------
    RepairResult byte_pass = repair(bytes, rule_budget, token_budget);
    stats.grammar_rules_used += byte_pass.rules_used;
    stats.grammar_tokens_used += byte_pass.tokens_used;
    if (byte_pass.budget_exhausted) stats.budget_exhausted = true;

    std::vector<Draft> drafts;
    if (!byte_pass.final_symbols.empty()) {
        // Candidates are the surviving (final-sequence) phrase occurrences.
        // Rules nested inside them are emitted as shared DAG structure in the
        // same fragment, not as separate candidates; otherwise an n-byte input
        // would produce O(n log n) overlapping candidates.  This is the bounded
        // phrase dictionary E5 §5.1 describes.
        std::map<u32, u64> seen_rule;
        for (std::size_t i = 0; i < byte_pass.final_symbols.size(); ++i) {
            const u32 sym = byte_pass.final_symbols[i];
            if (sym < kRuleBase) continue;
            if (byte_pass.final_offsets[i] > ~u64{0} - *segment_begin) {
                return MeasureCode::Limit;
            }
            const u64 occurrence = seen_rule[sym]++;
            Draft draft;
            draft.begin = *segment_begin + byte_pass.final_offsets[i];
            draft.length = byte_pass.symbols[sym].length;
            draft.origin = Origin::Grammar;
            draft.family = (occurrence == 0u) ? 0u : 2u;
            draft.rule = sym;
            draft.param = sym - kRuleBase;
            drafts.push_back(draft);
        }
    }

    // --- Bit-plane induction (proposal only) ---------------------------------
    std::vector<RepairResult> planes;
    planes.reserve(8u);
    ShapeTable shape_table;
    std::vector<std::vector<u32>> plane_shapes;
    plane_shapes.reserve(8u);
    bool planes_aligned = true;
    bool any_plane_rule = false;

    if (*length > 0u) {
        std::vector<u8> plane_tokens(static_cast<std::size_t>(*length));
        for (u32 plane = 0; plane < 8u; ++plane) {
            for (u64 i = 0; i < *length; ++i) {
                plane_tokens[static_cast<std::size_t>(i)] =
                    static_cast<u8>((bytes[static_cast<std::size_t>(i)] >> plane) & 1u);
            }
            RepairResult pass = repair(plane_tokens, rule_budget, token_budget);
            stats.grammar_rules_used += pass.rules_used;
            stats.grammar_tokens_used += pass.tokens_used;
            stats.bitplane_planes_attempted += 1u;
            stats.bitplane_rules += pass.rules.size();
            if (pass.budget_exhausted) stats.budget_exhausted = true;
            if (!pass.rules.empty()) any_plane_rule = true;

            std::vector<u32> memo(pass.symbols.size(), kNone);
            std::vector<u32> shapes;
            shapes.reserve(pass.final_symbols.size());
            for (const u32 sym : pass.final_symbols) {
                shapes.push_back(shape_table.symbol_shape(sym, pass.symbols,
                                                          pass.rules, memo));
            }
            plane_shapes.push_back(std::move(shapes));
            planes.push_back(std::move(pass));
        }
        for (std::size_t p = 1; p < plane_shapes.size(); ++p) {
            if (plane_shapes[p] != plane_shapes[0]) {
                planes_aligned = false;
                break;
            }
        }
    } else {
        planes_aligned = false;
    }

    const std::vector<Shape>& shapes = shape_table.shapes();
    if (*length == 0u) {
        stats.bitplane_discard_reasons.emplace_back(
            "empty segment: no bit-plane token sequence");
    } else if (!any_plane_rule) {
        stats.bitplane_discard_reasons.emplace_back(
            "no bit-plane pair reached count >= 3; no byte-level rule to lift");
    } else if (!planes_aligned) {
        stats.bitplane_rules_discarded = stats.bitplane_rules;
        stats.bitplane_discard_reasons.emplace_back(
            "bit-plane rule structures differ across planes; the v2 algebra has "
            "no bit-plane transpose/selection node");
    } else {
        // Aligned planes: lift the shared shape position-wise to source bytes.
        const RepairResult& first = planes[0];
        std::map<u32, u64> seen_shape;
        for (std::size_t i = 0; i < first.final_symbols.size(); ++i) {
            const u32 sym = first.final_symbols[i];
            if (sym < kRuleBase) continue;
            if (first.final_offsets[i] > ~u64{0} - *segment_begin) {
                return MeasureCode::Limit;
            }
            const u32 shape_id = plane_shapes[0][i];
            Draft draft;
            draft.begin = *segment_begin + first.final_offsets[i];
            draft.length = first.symbols[sym].length;
            draft.origin = Origin::Grammar;
            draft.family = 1u;
            draft.shape = shape_id;
            draft.param = 0xFFu;
            drafts.push_back(draft);
            (void)seen_shape;
        }
        if (drafts.empty() ||
            std::none_of(drafts.begin(), drafts.end(),
                         [](const Draft& d) { return d.family == 1u; })) {
            stats.bitplane_discard_reasons.emplace_back(
                "aligned bit-plane shapes produced no surviving rule symbol");
        }
    }

    // --- Verify every draft; drop failures, never return them ----------------
    // E5 §9: the candidate cap is checked only after every discovered candidate
    // has been verified, so `Limit` never hides an unverified or partial term.
    std::vector<Candidate> candidates;
    candidates.reserve(drafts.size());
    for (const Draft& draft : drafts) {
        Candidate candidate;
        const bool ok = verify_candidate(source, segment, draft, byte_pass.symbols,
                                         byte_pass.rules, shapes, candidate);
        if (!ok) {
            stats.dropped_candidates += 1u;
            continue;
        }
        candidates.push_back(std::move(candidate));
    }

    std::sort(candidates.begin(), candidates.end(), candidate_less);
    candidates.erase(std::unique(candidates.begin(), candidates.end(),
                                 candidate_same_key),
                     candidates.end());

    stats.candidates_verified = candidates.size();
    bool cap_exceeded = false;
    if (candidates.size() > budget.candidates) {
        candidates.resize(static_cast<std::size_t>(budget.candidates));
        cap_exceeded = true;
        stats.budget_exhausted = true;
    }

    stats.candidates = candidates.size();
    stats.bitplane_candidates = static_cast<u64>(std::count_if(
        candidates.begin(), candidates.end(),
        [](const Candidate& c) { return c.origin == Origin::Grammar && c.family == 1u; }));

    if (cap_exceeded) return MeasureCode::Limit;
    return candidates;
}

}  // namespace

Budget budget_for_effort(u8 effort) noexcept {
    Budget base;
    if (effort > 9u) return base;
    if (effort == 5u) return base;
    const unsigned shift = (effort < 5u) ? (5u - effort) : (effort - 5u);
    auto scale = [effort, shift](u64 value) -> u64 {
        if (effort < 5u) {
            const u64 divisor = u64{1} << shift;
            const u64 scaled = value / divisor;
            return scaled == 0u ? 1u : scaled;
        }
        if (shift >= 63u) return ~u64{0};
        const u64 factor = u64{1} << shift;
        if (value > ~u64{0} / factor) return ~u64{0};
        return value * factor;
    };
    base.grammar_rules = scale(base.grammar_rules);
    base.grammar_tokens = scale(base.grammar_tokens);
    base.transform_trials = scale(base.transform_trials);
    base.generator_trials = scale(base.generator_trials);
    base.index_candidates = scale(base.index_candidates);
    base.candidates = scale(base.candidates);
    return base;
}

E5Result<bool> verify_candidate(Source& source, const Candidate& candidate) {
    const BigInt declared = source.size();
    if (candidate.where.begin.compare(BigInt::zero()) < 0 ||
        candidate.where.end.compare(candidate.where.begin) < 0 ||
        candidate.where.end.compare(declared) > 0) {
        return false;
    }
    const auto length = candidate.where.end.sub(candidate.where.begin);
    if (!length.ok()) return false;
    const auto length_u64 = length.value().to_u64_checked();
    if (!length_u64.has_value()) return MeasureCode::Limit;
    if (!check_well_formed(candidate.fragment).ok()) return false;
    if (!check_canonical(candidate.fragment).ok()) return false;
    if (candidate.fragment.total_length != length.value()) return false;
    CompareSink sink(source, candidate.where.begin.to_u64_checked().value_or(0u),
                     *length_u64);
    if (!eval_stream(candidate.fragment, sink).ok()) return false;
    return sink.ok();
}

E5Result<std::vector<Candidate>> induce(Source& source,
                                        const Segment& segment,
                                        const Budget& budget,
                                        GrammarStats& stats) {
    return induce_impl(source, segment, budget, stats);
}

E5Result<std::vector<Candidate>> induce(Source& source,
                                        const Segment& segment,
                                        const Policy& policy,
                                        GrammarStats& stats) {
    if (!effort_in_domain(static_cast<u32>(policy.effort))) {
        stats = GrammarStats{};
        return MeasureCode::Invalid;
    }
    return induce_impl(source, segment, budget_for_effort(policy.effort), stats);
}

E5Result<std::vector<Candidate>> induce(Source& source,
                                        const Segment& segment,
                                        const Budget& budget) {
    GrammarStats stats;
    return induce_impl(source, segment, budget, stats);
}

E5Result<std::vector<Candidate>> induce(Source& source,
                                        const Segment& segment,
                                        const Policy& policy) {
    GrammarStats stats;
    return induce(source, segment, policy, stats);
}

}  // namespace marp::v2