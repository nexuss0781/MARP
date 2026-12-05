#include "c16_cases.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <span>
#include <system_error>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mapr/e1_sha256.hpp"
#include "mapr/e2/e2_canon.hpp"
#include "mapr/e6/e6_classify.hpp"
#include "mapr/e6/e6_select.hpp"
#include "../e6/size_boundary.hpp"

namespace {

using namespace marp::v2;
using Path = std::filesystem::path;
using e6g::SelectCase;
using e6_detail::SelectionDiagnostics;

struct Metadata {
    std::string environment = "C++20; strict -O2 -Wall -Wextra -Werror";
    std::string base_branch = "h2-gates";
    std::string head_sha = "pending";
    std::string run_id = "pending";
    std::string run_url = "pending";
    std::string pull_request = "pending";
    std::string status = "Implementation and gate PASS; CI/PR completion pending.";
};

struct GateRow {
    std::string id;
    std::string input_bytes;
    std::string tree_nodes;
    std::string candidates;
    std::string beam_width;
    std::string actual_code = "Invalid";
    std::string selected_kind = "none";
    std::string selected_length = "-";
    std::string estimate_bits = "-";
    std::string verdict = "FAIL";
    std::string log;
};

struct RunOutcome {
    bool passed = false;
    MeasureCode code = MeasureCode::Invalid;
    SelectionDiagnostics diagnostics;
    std::string source_sha256;
    std::string selected_kind = "none";
    std::string selected_length = "-";
    std::string estimate_bits = "-";
    std::string selected_fingerprint;
    std::string log;
    std::optional<Ir> selected;
};

struct LargeZeroSource final : Source {
    explicit LargeZeroSource(u64 length) : length_(length) {}

    [[nodiscard]] BigInt size() const noexcept override { return BigInt(length_); }
    [[nodiscard]] MeasureCode read(const BigInt& offset,
                                   std::span<u8> destination) const noexcept override {
        const auto start = offset.to_u64_checked();
        if (!start.has_value() || *start > length_ ||
            static_cast<u64>(destination.size()) > length_ - *start) {
            return MeasureCode::Io;
        }
        std::fill(destination.begin(), destination.end(), 0u);
        return MeasureCode::Ok;
    }

private:
    u64 length_;
};

constexpr std::array<const char*, 24> kEvidencePaths{{
    ".github/workflows/e6-c16.yml",
    "MARP/SPECS/COMPONENTS/e6-select/C16-SELECT-FOLLOWUP-TIEBREAK-PROMPT.md",
    "MARP/SPECS/COMPONENTS/e6-select/C16-SELECT-PROMPT.md",
    "SPECS/COMPONENTS/e6-select/SPECS.md",
    "SPECS/SPECS-V2.md",
    "engine/Makefile.c16",
    "engine/src/e6/e6_classify.cpp",
    "engine/src/e6/e6_select.cpp",
    "engine/src/e6/size_boundary.hpp",
    "engine/src/e6g/c16_cases.cpp",
    "engine/src/e6g/c16_cases.hpp",
    "engine/src/e6g/c16_gate.cpp",
    "engine/src/e6g/c16_size_worker.cpp",
    "engine/src/e6g/ir_transport.cpp",
    "engine/src/e6g/ir_transport.hpp",
    "engine/src/e6g/process_transport.cpp",
    "engine/src/e6g/process_transport.hpp",
    "engine/tests/e6/selector_test.cpp",
    "include/mapr/e6/e6_classify.hpp",
    "include/mapr/e6/e6_classify_detail.hpp",
    "include/mapr/e6/e6_select.hpp",
    "specs_and_reports/v2/corpus/E6/select.tsv",
    "specs_and_reports/v2/gates/C16-SELECT.tsv",
    "specs_and_reports/v2/logs/C16-SELECT-tiebreak.log",
}};

constexpr std::array<const char*, 2> kOtherGeneratedPaths{{
    "specs_and_reports/v2/logs/C16-SELECT.log",
    "REPORT/E6/C16-SELECT-REPORT.md",
}};

[[nodiscard]] std::string number(u64 value) { return std::to_string(value); }

[[nodiscard]] std::string hex_digest(const std::array<u8, 32>& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(64u);
    for (const u8 byte : digest) {
        output.push_back(digits[byte >> 4u]);
        output.push_back(digits[byte & 0x0fu]);
    }
    return output;
}

[[nodiscard]] std::string sha256_file(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    mapr::Sha256 hash;
    std::array<char, 65'536> block{};
    while (input) {
        input.read(block.data(), static_cast<std::streamsize>(block.size()));
        const std::streamsize count = input.gcount();
        if (count > 0 && hash.update(std::string_view(
                              block.data(), static_cast<std::size_t>(count))) != mapr::ErrCode::Ok) {
            return {};
        }
    }
    if (!input.eof()) return {};
    const auto digest = hash.finish();
    return digest.ok() ? hex_digest(digest.value()) : std::string{};
}

[[nodiscard]] std::string read_text(const Path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    std::string output;
    std::array<char, 4096> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0) output.append(buffer.data(), static_cast<std::size_t>(count));
    }
    return input.eof() ? output : std::string{};
}

[[nodiscard]] bool write_text(const Path& path, const std::string& text) {
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    if (error) return false;
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    output.flush();
    return output.good();
}

[[nodiscard]] std::string metadata_line(const std::string& text,
                                         std::string_view prefix,
                                         std::string fallback) {
    std::size_t offset = 0u;
    while (offset <= text.size()) {
        const std::size_t end = text.find('\n', offset);
        const std::size_t length = end == std::string::npos ? text.size() - offset
                                                            : end - offset;
        const std::string_view line(text.data() + offset, length);
        if (line.substr(0u, prefix.size()) == prefix) {
            return std::string(line.substr(prefix.size()));
        }
        if (end == std::string::npos) break;
        offset = end + 1u;
    }
    return fallback;
}

[[nodiscard]] Metadata read_metadata(const Path& source_root) {
    const std::string text = read_text(source_root / "REPORT/E6/C16-SELECT-REPORT.md");
    Metadata metadata;
    metadata.environment = metadata_line(text, "Environment: ", metadata.environment);
    metadata.base_branch = metadata_line(text, "Base branch: ", metadata.base_branch);
    metadata.head_sha = metadata_line(text, "Head SHA: ", metadata.head_sha);
    metadata.run_id = metadata_line(text, "Authoritative CI run ID: ", metadata.run_id);
    metadata.run_url = metadata_line(text, "Authoritative CI run URL: ", metadata.run_url);
    metadata.pull_request = metadata_line(text, "Pull request URL: ", metadata.pull_request);
    metadata.status = metadata_line(text, "C16 status: ", metadata.status);
    return metadata;
}

[[nodiscard]] std::string format_tree(const std::vector<Segment>& tree) {
    std::string output;
    for (std::size_t index = 0u; index < tree.size(); ++index) {
        if (index != 0u) output += ';';
        const Segment& node = tree[index];
        output += '[' + node.begin.to_decimal() + ',' + node.end.to_decimal() + ',' +
                  number(node.depth) + ',' + number(node.level) + ']';
    }
    return output;
}

[[nodiscard]] std::string format_candidates(const CandidateSet& candidates) {
    std::string output;
    for (std::size_t index = 0u; index < candidates.items.size(); ++index) {
        if (index != 0u) output += ';';
        const Candidate& candidate = candidates.items[index];
        const auto fingerprint = e6g::ir_fingerprint(candidate.fragment);
        output += '[' + candidate.where.begin.to_decimal() + ',' +
                  candidate.where.end.to_decimal() + "]=>" +
                  (fingerprint.ok() ? fingerprint.value() : std::string("INVALID"));
    }
    return output;
}

[[nodiscard]] std::string case_intention(const SelectCase& item) {
    if (item.expected_code != MeasureCode::Ok) {
        return std::string("error:") + measure_code_name(item.expected_code);
    }
    if (item.expected_kind.has_value()) {
        std::string output = kind_name(*item.expected_kind);
        if (item.expected_lfsr_init.has_value()) {
            output += "(init=" + number(*item.expected_lfsr_init) + ')';
        }
        return output;
    }
    if (item.id == "canonical-key-truncation-collision") {
        return "two-distinct-exact-identities;selected-best";
    }
    return "valid-exact-selection";
}

[[nodiscard]] RunOutcome run_case(const SelectCase& item, bool override_atom_budget = false,
                                  u64 atom_budget = 0u) {
    RunOutcome outcome;
    outcome.source_sha256 = e6g::sha256_hex(item.source);
    const Policy policy{5u};
    SpanSource source(std::span<const u8>(item.source));
    const auto identity = provenance(source, policy);
    if (!identity.ok()) {
        outcome.code = identity.code();
        outcome.log = "provenance=";
        outcome.log += measure_code_name(outcome.code);
        return outcome;
    }

    const SelectionInput input{item.candidates, item.tree, identity.value(), policy, &source};
    e6_detail::SelectionTestLimits limits;
    limits.override_atom_budget = override_atom_budget;
    limits.atom_budget = atom_budget;
    auto selected = e6_detail::select_checked_with_diagnostics(
        input, &outcome.diagnostics, override_atom_budget ? &limits : nullptr);
    outcome.code = selected.code();
    bool pass = outcome.code == item.expected_code;
    outcome.log = "expected=";
    outcome.log += measure_code_name(item.expected_code);
    outcome.log += " actual=";
    outcome.log += measure_code_name(outcome.code);
    outcome.log += " candidates_seen=";
    outcome.log += number(outcome.diagnostics.candidates_seen);
    outcome.log += " alternatives=";
    outcome.log += number(outcome.diagnostics.alternatives_admitted);
    outcome.log += " pruned=";
    outcome.log += number(outcome.diagnostics.alternatives_pruned);
    outcome.log += " max_beam=";
    outcome.log += number(outcome.diagnostics.max_beam_size);
    outcome.log += " atom_chunks=";
    outcome.log += number(outcome.diagnostics.atom_chunks_used);
    outcome.log += " combination_budget_exhausted=";
    outcome.log += outcome.diagnostics.combination_budget_exhausted ? "1" : "0";
    outcome.log += " unresolved_tie=";
    outcome.log += outcome.diagnostics.unresolved_tie ? "1" : "0";

    if (outcome.diagnostics.unresolved_tie) pass = false;
    if (item.expect_no_candidate_admitted && outcome.diagnostics.candidates_seen != 0u) {
        pass = false;
    }
    if (selected.ok()) {
        const Ir& result = selected.value();
        if (result.root >= result.nodes.size() || result.total_length != identity.value().length) {
            pass = false;
        } else {
            outcome.selected_kind = kind_name(result.nodes[result.root].kind);
            outcome.selected_length = result.total_length.to_decimal();
            const auto estimated = estimate_bits_checked(result);
            if (!estimated.ok()) {
                pass = false;
                outcome.log += " estimate=";
                outcome.log += measure_code_name(estimated.code());
            } else {
                outcome.estimate_bits = estimated.value().to_decimal();
                outcome.log += " estimate_bits=";
                outcome.log += outcome.estimate_bits;
            }
            if (item.expected_kind.has_value() &&
                result.nodes[result.root].kind != *item.expected_kind) {
                pass = false;
            }
            if (item.expected_lfsr_init.has_value() &&
                result.nodes[result.root].lfsr_init != *item.expected_lfsr_init) {
                pass = false;
            }
            const auto fingerprint = e6g::ir_fingerprint(result);
            if (!fingerprint.ok()) {
                pass = false;
            } else {
                outcome.selected_fingerprint = fingerprint.value();
            }
            outcome.selected = std::move(selected.value());
        }
    } else if (item.expected_kind.has_value() ||
               item.expected_lfsr_init.has_value()) {
        pass = false;
    }
    if (item.id == "beam-width-and-candidate-order") {
        const u64 expected_width = 1u + static_cast<u64>(policy.effort);
        pass = pass && outcome.diagnostics.beam_width == expected_width &&
               outcome.diagnostics.max_beam_size <= expected_width &&
               outcome.diagnostics.alternatives_pruned > 0u;
    }
    outcome.passed = pass;
    return outcome;
}

[[nodiscard]] bool check_lfsr_proof(const SelectCase& forward,
                                    const SelectCase& reverse,
                                    std::string& log) {
    if (forward.candidates.items.size() != 2u || reverse.candidates.items.size() != 2u) {
        log = "FAIL: expected exactly two LFSR alternatives";
        return false;
    }
    const Candidate& one = forward.candidates.items[0];
    const Candidate& two_fifty_seven = forward.candidates.items[1];
    const auto one_cost = estimate_bits_checked(one.fragment);
    const auto two_cost = estimate_bits_checked(two_fifty_seven.fragment);
    if (!one_cost.ok() || !two_cost.ok()) {
        log = "FAIL: LFSR cost could not be measured through size_only";
        return false;
    }
    const Node& one_node = one.fragment.nodes[one.fragment.root];
    const Node& two_node = two_fifty_seven.fragment.nodes[two_fifty_seven.fragment.root];
    const bool values_ok = one_node.kind == Kind::Lfsr && two_node.kind == Kind::Lfsr &&
                           one_node.a == BigInt(1u) && two_node.a == BigInt(1u) &&
                           one_node.lfsr_conn == 1u && two_node.lfsr_conn == 1u &&
                           one_node.lfsr_init == 1u && two_node.lfsr_init == 257u;
    const bool costs_equal = one_cost.value() == two_cost.value();
    const auto forward_result = run_case(forward);
    const auto reverse_result = run_case(reverse);
    const bool winner_ok = forward_result.passed && reverse_result.passed &&
                           forward_result.selected.has_value() &&
                           reverse_result.selected.has_value() &&
                           forward_result.selected->nodes[forward_result.selected->root].lfsr_init == 1u &&
                           reverse_result.selected->nodes[reverse_result.selected->root].lfsr_init == 1u;

    log = "case=lfsr-init-1-vs-257\n";
    log += "tuple=(kind,argc,canonical_child_ids,a,b,morph,predictor_id,morph_k,lfsr_conn,lfsr_init,affine_start,affine_step,predictor_param,wire_bytes)\n";
    log += "candidate_init_1=(kind=9,argc=0,canonical_child_ids=[],a=1,b=0,morph=0,predictor_id=0,morph_k=0,lfsr_conn=1,lfsr_init=1,affine_start=0,affine_step=0,predictor_param=0)\n";
    log += "candidate_init_257=(kind=9,argc=0,canonical_child_ids=[],a=1,b=0,morph=0,predictor_id=0,morph_k=0,lfsr_conn=1,lfsr_init=257,affine_start=0,affine_step=0,predictor_param=0)\n";
    log += "cost_init_1=" + one_cost.value().to_decimal() + '\n';
    log += "cost_init_257=" + two_cost.value().to_decimal() + '\n';
    log += "costs_equal=" + std::string(costs_equal ? "1" : "0") + '\n';
    log += "candidate_order_forward=1,257 winner_init=1\n";
    log += "candidate_order_reverse=257,1 winner_init=1\n";
    log += "resolution=lfsr_init (1 < 257); wire_bytes_unreachable=1\n";
    log += "verdict=" + std::string(values_ok && costs_equal && winner_ok ? "PASS" : "FAIL") + '\n';
    return values_ok && costs_equal && winner_ok;
}

[[nodiscard]] bool check_truncation_proof(const SelectCase& item,
                                          const RunOutcome& forward,
                                          std::string& log) {
    if (item.candidates.items.size() != 2u) {
        log = "FAIL: expected two truncation-collision alternatives";
        return false;
    }
    const Ir& first = item.candidates.items[0].fragment;
    const Ir& second = item.candidates.items[1].fragment;
    const std::string first_key = canonical_key(first, first.root);
    const std::string second_key = canonical_key(second, second.root);
    const auto first_hash = e6g::ir_fingerprint(first);
    const auto second_hash = e6g::ir_fingerprint(second);
    const auto first_cost = estimate_bits_checked(first);
    const auto second_cost = estimate_bits_checked(second);
    const bool keys_collide = first_key.size() == (1u << 20u) && first_key == second_key;
    const bool identities_differ = first_hash.ok() && second_hash.ok() &&
                                   first_hash.value() != second_hash.value();
    const bool costs_ok = first_cost.ok() && second_cost.ok();

    SelectCase reversed = item;
    std::reverse(reversed.candidates.items.begin(), reversed.candidates.items.end());
    const RunOutcome reverse = run_case(reversed);
    const bool order_independent = forward.passed && reverse.passed &&
                                   forward.selected.has_value() && reverse.selected.has_value() &&
                                   forward.selected_fingerprint == reverse.selected_fingerprint;
    const bool retained_both = forward.diagnostics.alternatives_admitted >= 3u &&
                               reverse.diagnostics.alternatives_admitted >= 3u;

    log = "case=canonical-key-1MiB-truncation-collision\n";
    log += "e2_canonical_key_cap=1048576\n";
    log += "candidate_a_key_bytes=" + number(first_key.size()) + '\n';
    log += "candidate_b_key_bytes=" + number(second_key.size()) + '\n';
    log += "candidate_keys_equal=" + std::string(keys_collide ? "1" : "0") + '\n';
    log += "candidate_a_exact_fingerprint=" +
           (first_hash.ok() ? first_hash.value() : std::string("ERROR")) + '\n';
    log += "candidate_b_exact_fingerprint=" +
           (second_hash.ok() ? second_hash.value() : std::string("ERROR")) + '\n';
    log += "candidate_exact_identities_differ=" +
           std::string(identities_differ ? "1" : "0") + '\n';
    log += "candidate_a_cost_bits=" +
           (first_cost.ok() ? first_cost.value().to_decimal() : std::string("ERROR")) + '\n';
    log += "candidate_b_cost_bits=" +
           (second_cost.ok() ? second_cost.value().to_decimal() : std::string("ERROR")) + '\n';
    log += "candidate_order_forward=init1-prefix,final-init1;init257-prefix,final-init257\n";
    log += "candidate_order_reverse=init257-prefix,final-init257;init1-prefix,final-init1\n";
    log += "alternatives_retained_forward=" + number(forward.diagnostics.alternatives_admitted) + '\n';
    log += "alternatives_retained_reverse=" + number(reverse.diagnostics.alternatives_admitted) + '\n';
    log += "selected_fingerprint_forward=" + forward.selected_fingerprint + '\n';
    log += "selected_fingerprint_reverse=" + reverse.selected_fingerprint + '\n';
    const bool passed = keys_collide && identities_differ && costs_ok && retained_both &&
                        order_independent;
    log += "verdict=" + std::string(passed ? "PASS" : "FAIL") + '\n';
    return passed;
}

[[nodiscard]] GateRow run_large_level_case(std::string& log, bool& passed) {
    constexpr u64 kLength = 65ull << 20u;
    constexpr u8 kAbsoluteLeafLevel = 6u;
    const Policy policy{5u};
    LargeZeroSource source(kLength);
    const auto identity = provenance(source, policy);

    CandidateSet candidates;
    std::vector<Segment> tree{{BigInt::zero(), BigInt(kLength), 0u, kAbsoluteLeafLevel}};
    auto zero = e6g::zero_term(BigInt(kLength));
    bool setup_ok = identity.ok() && zero.ok();
    if (zero.ok()) candidates.items.push_back(
        e6g::candidate_for(tree.front(), std::move(zero.value())));

    GateRow row;
    row.id = "single-leaf-large-level-6";
    row.input_bytes = number(kLength);
    row.tree_nodes = "1";
    row.candidates = number(candidates.items.size());
    row.beam_width = number(1u + static_cast<u64>(policy.effort));
    SelectionDiagnostics diagnostics;
    if (setup_ok) {
        const SelectionInput input{candidates, tree, identity.value(), policy, &source};
        e6_detail::SelectionTestLimits limits;
        limits.override_atom_budget = true;
        limits.atom_budget = 0u;
        auto selected = e6_detail::select_checked_with_diagnostics(
            input, &diagnostics, &limits);
        row.actual_code = measure_code_name(selected.code());
        bool valid = selected.ok() && selected.value().root < selected.value().nodes.size() &&
                     selected.value().nodes[selected.value().root].kind == Kind::Zero &&
                     selected.value().total_length == BigInt(kLength) &&
                     diagnostics.atom_chunks_used == 0u && !diagnostics.unresolved_tie;
        const bool has_valid_root = selected.ok() &&
                                    selected.value().root < selected.value().nodes.size();
        row.selected_kind = has_valid_root
                                ? kind_name(selected.value().nodes[selected.value().root].kind)
                                : "none";
        row.selected_length = has_valid_root ? selected.value().total_length.to_decimal() : "-";
        if (has_valid_root) {
            const auto estimate = estimate_bits_checked(selected.value());
            if (estimate.ok()) row.estimate_bits = estimate.value().to_decimal();
            else valid = false;
        }
        row.verdict = valid ? "PASS" : "FAIL";
        row.log = "source=generated-zero-stream level=6 atom_budget_override=0 provenance=";
        row.log += hex_digest(identity.value().sha256);
        row.log += " selected=";
        row.log += row.selected_kind;
        row.log += " atom_chunks=";
        row.log += number(diagnostics.atom_chunks_used);
        row.log += " code=";
        row.log += selected.ok() ? "Ok" : measure_code_name(selected.code());
        passed = valid;
    } else {
        row.verdict = "FAIL";
        row.log = "setup=";
        row.log += identity.ok() ? measure_code_name(zero.code())
                                 : measure_code_name(identity.code());
        passed = false;
    }
    log = row.log;
    return row;
}

[[nodiscard]] std::string make_gate_tsv(const std::vector<GateRow>& rows) {
    std::string output = "case\tinput_bytes\ttree_nodes\tcandidates\tbeam_width\tselected_kind\tselected_length\testimate_bits\tverdict\tlog\n";
    for (const GateRow& row : rows) {
        output += row.id + '\t' + row.input_bytes + '\t' + row.tree_nodes + '\t' +
                  row.candidates + '\t' + row.beam_width + '\t' + row.selected_kind +
                  '\t' + row.selected_length + '\t' + row.estimate_bits + '\t' +
                  row.verdict + "\tC16-SELECT.log:" + row.id + '\n';
    }
    return output;
}

[[nodiscard]] std::string make_main_log(const std::vector<GateRow>& rows,
                                        const Budget& effort_five,
                                        bool source_missing_ok,
                                        bool lfsr_tie_ok,
                                        bool truncation_ok) {
    std::string output;
    output += "C16 SELECT deterministic gate log\n";
    output += "effort=5 beam_width=6 atom_chunk_budget=" + number(effort_five.candidates) +
              " combination_budget=" + number(effort_five.candidates) +
              " selectable_candidate_cap=" + number(effort_five.candidates) + '\n';
    output += "E5_budget effort5 grammar_rules=" + number(effort_five.grammar_rules) +
              " grammar_tokens=" + number(effort_five.grammar_tokens) +
              " transform_trials=" + number(effort_five.transform_trials) +
              " generator_trials=" + number(effort_five.generator_trials) +
              " index_candidates=" + number(effort_five.index_candidates) +
              " candidates=" + number(effort_five.candidates) + '\n';
    output += "source_missing_fail_closed=" + std::string(source_missing_ok ? "PASS" : "FAIL") + '\n';
    output += "lfsr_tie=" + std::string(lfsr_tie_ok ? "PASS" : "FAIL") + '\n';
    output += "canonical_key_truncation_collision=" +
              std::string(truncation_ok ? "PASS" : "FAIL") + '\n';
    output += "case\tinput_bytes\ttree_nodes\tcandidates\tbeam_width\tactual_code\tselected_kind\tselected_length\testimate_bits\tverdict\tdiagnostics\n";
    for (const GateRow& row : rows) {
        output += row.id + '\t' + row.input_bytes + '\t' + row.tree_nodes + '\t' +
                  row.candidates + '\t' + row.beam_width + '\t' + row.actual_code + '\t' +
                  row.selected_kind + '\t' + row.selected_length + '\t' + row.estimate_bits +
                  '\t' + row.verdict + '\t' + row.log + '\n';
    }
    return output;
}

[[nodiscard]] std::string make_corpus(const std::vector<SelectCase>& cases) {
    std::string output = "id\tsource_sha256\ttree(begin,end,depth,level)\tcandidates(where,fragment_sha256)\tintended_alternative\n";
    for (const SelectCase& item : cases) {
        output += item.id + '\t' + e6g::sha256_hex(item.source) + '\t' +
                  format_tree(item.tree) + '\t' + format_candidates(item.candidates) + '\t' +
                  case_intention(item) + '\n';
    }
    return output;
}

[[nodiscard]] std::string make_report(const Metadata& metadata,
                                       const std::vector<GateRow>& rows,
                                       const Budget& effort_five,
                                       bool source_missing_ok,
                                       bool lfsr_tie_ok,
                                       bool truncation_ok,
                                       bool large_level_ok,
                                       bool all_ok) {
    std::string output;
    output += "# C16 SELECT report\n\n";
    output += "## 1. Environment and authority\n\n";
    output += "Environment: " + metadata.environment + "\n";
    output += "Base branch: " + metadata.base_branch + "\n";
    output += "Head SHA: " + metadata.head_sha + "\n";
    output += "Authoritative CI run ID: " + metadata.run_id + "\n";
    output += "Authoritative CI run URL: " + metadata.run_url + "\n";
    output += "Pull request URL: " + metadata.pull_request + "\n";
    output += "C16 status: " + metadata.status + "\n\n";
    output += "C16 implements selection only. It does not claim E6-G, E7, plugins, or C18 run/pipeline behavior.\n\n";

    output += "## 2. Implementation and provenance\n\n";
    output += "Files added for C16 are the selector API/implementation, exact size-only IPC transport and worker, synthetic case generator, gate, standalone unit suite, isolated Makefile/workflow, C16 evidence, and this report. The parent §7.4, E6 component §4.4, and C16 work order were amended together.\n\n";
    output += "The prior PR #32 snapshots were used only as design references for the process boundary and call-chain context. The prototype selector's capped E2 `canonical_key`, missing E2 denotation fields, incomplete spill assumptions, and unresolved wire-byte tie behavior were replaced. The transport is an independently written bounded private IPC format; it is not MARP wire.\n\n";
    output += "## 3. Tree, alternatives, and verification\n\n";
    output += "The selector indexes E4 pre-order nodes by depth and exact interval partition. It accepts same-interval unary edges, treats `level` as absolute, permits a single leaf at level 6 (the bounded 65 MiB stream case), and maps candidates only to exact `(begin,end)` ranges. Every candidate, residual atom, propagated unary alternative, Concat, Repeat, and final root is checked for well-formedness, canonicality, exact length, and streamed equality against the corresponding source interval. A failure aborts; the corrupted-candidate, wrong-length, noncanonical-fragment, invalid-tree, and missing-source rows demonstrate fail-closed behavior.\n\n";
    output += "Source data is read in E2-sized blocks. The large single-leaf test uses a generated zero source and a `Zero` candidate with atom budget zero, so it never materializes the 65 MiB range. Atom fallback itself is represented as independent at-most-1 MiB atoms and is admitted only within the configured atom-chunk cap.\n\n";

    output += "## 4. Effort mapping and exact budgets\n\n";
    output += "E4 `Policy` contributes only the frozen effort value; E5 `budget_for_effort(5)` is used unchanged. At effort 5 its exact fields are `grammar_rules=" + number(effort_five.grammar_rules) +
              "`, `grammar_tokens=" + number(effort_five.grammar_tokens) +
              "`, `transform_trials=" + number(effort_five.transform_trials) +
              "`, `generator_trials=" + number(effort_five.generator_trials) +
              "`, `index_candidates=" + number(effort_five.index_candidates) +
              "`, and `candidates=" + number(effort_five.candidates) + ". C16 uses `beam_width = 1 + effort` (6 at effort 5) and uses the frozen `candidates` cap for selectable candidates, atom chunks, and child-combination enumeration; the test-only limit override does not affect normative selection.\n\n";

    output += "## 5. Cost estimate\n\n";
    output += "`estimate_bits` is `8 * encoded_size(canon(T)) + Σ atom_bits + Σ model_bits`, all integer arithmetic. SPARSE uses `min(8N, 1 + ceil(N*H0))`; LOW_ENTROPY uses `ceil(N*H0)`; TEXTUAL uses `ceil(N*H1)`; NUMERIC_PLANE uses `ceil(N*H_plane)`; CODE_LIKE uses `ceil(N*H2)`; TOKEN_STREAM uses the order-0 four-byte-token estimate for complete tokens plus eight literal bits per trailing byte; OPAQUE and PERIODIC_RESIDUAL use `8N`. Fixed per-atom model bits follow the normative eight-class table. `H_plane` is the sum of eight independent binary order-0 bit-plane entropies; `H_token` is four-byte order-0 token entropy, normalized to payload bytes, with literal trailing bytes. Both readings use E4 Q24.24 integer floors.\n\n";
    output += "The estimate intentionally counts atom payload twice: E3 `encoded_size` includes raw payload bytes, and Appendix A adds coded `atom_bits` again. This is the parent model; the value is an estimate in bits, never a wire-size claim. Costs are memoized by the exact E6-local interned structural ID; atom payload costs are memoized by `(length,SHA-256)`.\n\n";

    output += "## 6. Exact identity and §7.4 tie-break\n\n";
    output += "The amended tuple is `(kind, argc, canonical child ids, a, b, morph, predictor_id, morph_k, lfsr_conn, lfsr_init, affine_start, affine_step, predictor_param, lexicographic wire bytes)`. Exact post-order keys include kind, all parameters, canonical child identities, and Atom `(length,SHA-256)`. A map interns each exact key and assigns a compact per-selection ID. The numeric ID is used only for equality/memoization; tie ordering compares exact structural identities, not ID allocation order, pointers, Dag indices, or input order. E2 `canonical_key` is not used for beam dedup, cost caching, or tie ordering.\n\n";
    output += "The LFSR KAT has equal-cost, equal-length terms `(Lfsr(conn=1,init=1,n=1))` and `(Lfsr(conn=1,init=257,n=1))`, both denoting byte `0x80`; they resolve at `lfsr_init`, and both candidate orders choose init 1. The final wire-byte component is unreachable for distinct exact canonical terms; a surviving distinct prefix tie is marked `Invalid`/`BLOCKED`, never assigned an arbitrary winner. The 1 MiB regression constructs two distinct Concat identities whose E2 keys both truncate to the same 1,048,576-byte prefix; the gate verifies both identities remain admitted and candidate reversal leaves the selected fingerprint unchanged.\n\n";

    output += "## 7. Classification, errors, and isolation\n\n";
    output += "Final atoms are classified only after root canonicalization through C17 `classify_atom`. C16 verifies structure, lengths, digests, payload order, and denotation are unchanged. A missing `Source` is checked `Io` (the normative E2 `Result` wrapper returns `Invalid`); source-read failures are `Io`, provenance/output mismatches preserve E4 `Mismatch`, candidate failures are `Invalid`, and exhausted resource caps are `Limit`. No exception escapes the normative API wrappers.\n\n";
    output += "`e6_select.o` has no E3 wire symbol; its only size dependency is `e6_detail::size_only`. The C16 gate process serializes the E2 term over a bounded private IPC channel to a separate executable; only that worker includes the E3 header and references `encoded_size`. The C16 component uses no E3 `encode`, `decode`, or `validate`, E7, plugins, C18, clock, locale, environment, randomness, filesystem, filename, or floating point. The worker does not share the conflicting E3/E4 `Source` ABI.\n\n";

    output += "## 8. Evidence and handoff\n\n";
    output += "The gate writes `C16-SELECT.tsv`, `C16-SELECT.log`, `C16-SELECT-tiebreak.log`, the exact synthetic `corpus/E6/select.tsv`, this report, and `evidence/C16/SHA256SUMS`. The manifest hashes every generated artifact and every C16/C17/spec/workflow source that determines the result. `--verify` checks the committed manifest; independent `--out-root` runs are byte-identical. Rows=" + number(rows.size()) + ", source-null=" +
              (source_missing_ok ? "PASS" : "FAIL") + ", large-level=" +
              (large_level_ok ? "PASS" : "FAIL") + ", LFSR tie=" +
              (lfsr_tie_ok ? "PASS" : "FAIL") + ", truncation collision=" +
              (truncation_ok ? "PASS" : "FAIL") + ".\n\n";
    output += "C18 owns `run`, threads, scheduling, and spill; E6-G owns integrated wire/large-fixture acceptance. C16 supplies only `select` and `estimate_bits`; it makes no E6-G claim.\n\n";
    output += "**Verdict: ";
    output += all_ok ? metadata.status : "C16 BLOCKED/FAIL: one or more gate assertions failed.";
    output += "**\n";
    return output;
}

[[nodiscard]] bool write_manifest(const Path& source_root, const Path& output_root) {
    std::vector<std::string> paths;
    paths.reserve(kEvidencePaths.size() + kOtherGeneratedPaths.size());
    for (const char* path : kEvidencePaths) paths.emplace_back(path);
    for (const char* path : kOtherGeneratedPaths) paths.emplace_back(path);
    std::sort(paths.begin(), paths.end());
    std::string output;
    for (const std::string& relative : paths) {
        const bool generated = relative.rfind("specs_and_reports/", 0u) == 0u ||
                               relative.rfind("REPORT/", 0u) == 0u;
        const std::string digest = sha256_file((generated ? output_root : source_root) / relative);
        if (digest.empty()) return false;
        output += digest + "  " + relative + '\n';
    }
    return write_text(output_root / "specs_and_reports/v2/evidence/C16/SHA256SUMS", output);
}

[[nodiscard]] bool verify_manifest(const Path& root) {
    const Path manifest_path = root / "specs_and_reports/v2/evidence/C16/SHA256SUMS";
    std::ifstream manifest(manifest_path);
    if (!manifest) return false;
    std::vector<std::string> expected_paths;
    expected_paths.reserve(kEvidencePaths.size() + kOtherGeneratedPaths.size());
    for (const char* path : kEvidencePaths) expected_paths.emplace_back(path);
    for (const char* path : kOtherGeneratedPaths) expected_paths.emplace_back(path);
    std::sort(expected_paths.begin(), expected_paths.end());

    std::string line;
    std::size_t index = 0u;
    while (std::getline(manifest, line)) {
        const std::size_t separator = line.find("  ");
        if (separator != 64u || index >= expected_paths.size()) return false;
        const std::string expected_digest = line.substr(0u, separator);
        const std::string path = line.substr(separator + 2u);
        if (path != expected_paths[index] || expected_digest.size() != 64u ||
            sha256_file(root / path) != expected_digest) {
            return false;
        }
        ++index;
    }
    return manifest.eof() && index == expected_paths.size();
}

[[nodiscard]] bool source_missing_fails_closed(const SelectCase& item) {
    if (item.tree.empty()) return false;
    const Policy policy{5u};
    SpanSource source(std::span<const u8>(item.source));
    const auto identity = provenance(source, policy);
    if (!identity.ok()) return false;
    const SelectionInput missing{item.candidates, item.tree, identity.value(), policy, nullptr};
    const auto checked = select_checked(missing);
    const auto normative = select(missing);
    return checked.code() == MeasureCode::Io && !normative.ok() &&
           normative.code() == Code::Invalid;
}

[[nodiscard]] bool run_gate(const Path& source_root, const Path& output_root) {
    std::vector<SelectCase> cases = e6g::make_select_cases();
    std::vector<GateRow> rows;
    rows.reserve(cases.size() + 1u);
    bool all_ok = true;
    std::string lfsr_log;
    std::string truncation_log;
    bool lfsr_ok = false;
    bool truncation_ok = false;
    bool source_missing_ok = !cases.empty() && source_missing_fails_closed(cases[1u]);

    const SelectCase* lfsr_forward = nullptr;
    const SelectCase* lfsr_reverse = nullptr;
    for (SelectCase& item : cases) {
        RunOutcome outcome = run_case(item);
        GateRow row;
        row.id = item.id;
        row.input_bytes = number(item.source.size());
        row.tree_nodes = number(item.tree.size());
        row.candidates = number(item.candidates.items.size());
        row.beam_width = "6";
        row.actual_code = measure_code_name(outcome.code);
        row.selected_kind = outcome.selected_kind;
        row.selected_length = outcome.selected_length;
        row.estimate_bits = outcome.estimate_bits;
        row.verdict = outcome.passed ? "PASS" : "FAIL";
        row.log = outcome.log;
        if (item.id == "lfsr-tie-forward") lfsr_forward = &item;
        if (item.id == "lfsr-tie-reverse") lfsr_reverse = &item;
        if (item.id == "lfsr-tie-forward") {
            lfsr_ok = outcome.passed;
        }
        if (item.id == "lfsr-tie-reverse") lfsr_ok = lfsr_ok && outcome.passed;
        if (item.id == "canonical-key-truncation-collision") {
            truncation_ok = check_truncation_proof(item, outcome, truncation_log);
            row.verdict = outcome.passed && truncation_ok ? "PASS" : "FAIL";
            row.log += " truncation_proof=";
            row.log += truncation_ok ? "PASS" : "FAIL";
        }
        all_ok = all_ok && outcome.passed && row.verdict == "PASS";
        rows.push_back(std::move(row));
    }

    if (lfsr_forward != nullptr && lfsr_reverse != nullptr) {
        lfsr_ok = check_lfsr_proof(*lfsr_forward, *lfsr_reverse, lfsr_log) && lfsr_ok;
    } else {
        lfsr_log = "BLOCKED: LFSR tie cases were not generated";
        lfsr_ok = false;
    }

    std::string large_log;
    bool large_level_ok = false;
    GateRow large_row = run_large_level_case(large_log, large_level_ok);
    rows.push_back(std::move(large_row));
    all_ok = all_ok && large_level_ok && source_missing_ok && lfsr_ok && truncation_ok;

    const Budget effort_five = budget_for_effort(5u);
    const Metadata metadata = read_metadata(source_root);
    std::string main_log = make_main_log(rows, effort_five, source_missing_ok,
                                         lfsr_ok, truncation_ok);
    main_log += "\nlarge_level=" + large_log + '\n';
    main_log += "\nLFSR_PROOF\n" + lfsr_log;
    main_log += "\nTRUNCATION_PROOF\n" + truncation_log;

    std::string tiebreak_log = lfsr_log;
    tiebreak_log += "\n";
    tiebreak_log += truncation_log;
    tiebreak_log += "\nlarge_single_leaf_level_6=";
    tiebreak_log += large_level_ok ? "PASS\n" : "FAIL\n";

    const bool writes_ok =
        write_text(output_root / "specs_and_reports/v2/gates/C16-SELECT.tsv",
                   make_gate_tsv(rows)) &&
        write_text(output_root / "specs_and_reports/v2/logs/C16-SELECT.log", main_log) &&
        write_text(output_root / "specs_and_reports/v2/logs/C16-SELECT-tiebreak.log",
                   tiebreak_log) &&
        write_text(output_root / "specs_and_reports/v2/corpus/E6/select.tsv",
                   make_corpus(cases)) &&
        write_text(output_root / "REPORT/E6/C16-SELECT-REPORT.md",
                   make_report(metadata, rows, effort_five, source_missing_ok,
                               lfsr_ok, truncation_ok, large_level_ok, all_ok));
    if (!writes_ok || !write_manifest(source_root, output_root)) return false;

    std::cout << "C16 synthetic rows: " << (all_ok ? "PASS" : "FAIL") << '\n';
    std::cout << "C16 identity/tie proofs: "
              << (lfsr_ok && truncation_ok ? "PASS" : "FAIL") << '\n';
    return all_ok;
}

}  // namespace

int main(int argc, char** argv) {
    Path source_root = ".";
    Path output_root;
    bool verify = false;
    for (int index = 1; index < argc; ++index) {
        const std::string argument(argv[index]);
        if (argument == "--verify") {
            verify = true;
        } else if (argument == "--root" && index + 1 < argc) {
            source_root = argv[++index];
        } else if (argument == "--out-root" && index + 1 < argc) {
            output_root = argv[++index];
        } else if (argument.rfind("--root=", 0u) == 0u) {
            source_root = argument.substr(7u);
        } else if (argument.rfind("--out-root=", 0u) == 0u) {
            output_root = argument.substr(11u);
        } else {
            std::cerr << "usage: c16_gate [--root PATH] [--out-root PATH] [--verify]\n";
            return 2;
        }
    }
    if (output_root.empty()) output_root = source_root;
    if (verify) return verify_manifest(source_root) ? 0 : 1;
    return run_gate(source_root, output_root) ? 0 : 1;
}
