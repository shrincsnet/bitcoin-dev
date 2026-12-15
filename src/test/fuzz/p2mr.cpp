// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <crypto/p521.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

// p2mr_script_path: a spend of an OP_2 <program> output is generated from the input, and
// VerifyScript and a model of the P2MR rules must agree on its result and its script error.
// The file has three parts:
//  - the model, which does not call the interpreter: Predict parses the witness and checks the
//    commitment, Run::Script runs a leaf script given as Items, and SigCheckModel judges
//    signatures;
//  - OracleChecker, a TransactionSignatureChecker that in half the runs takes signature parts
//    with a marker as valid, so that what follows a valid check is reached;
//  - the generator: GenSpend and its helpers build spends that the model can judge.

namespace {

using Bytes = std::vector<unsigned char>;

// The model below is written from BIP 341, BIP 342, BIP 360, doc/p2mr-pqc.md, bip-checkshrincs and
// SHRINCS.md. It uses the node's constants, and the values that those documents fix are checked
// here. The P-521 key sizes are not: the curve's encoding is not settled (see #3).
static_assert(TAPROOT_LEAF_TAPSCRIPT == 0xc0 && P2MR_LEAF_PQC == 0xc2 && P2MR_LEAF_ECC == 0xc4 && TAPROOT_LEAF_MASK == 0xfe);
static_assert(ANNEX_TAG == 0x50 && WITNESS_V2_P2MR_SIZE == 32);
static_assert(P2MR_CONTROL_BASE_SIZE == 1 && TAPROOT_CONTROL_NODE_SIZE == 32 && TAPROOT_CONTROL_MAX_NODE_COUNT == 128);
static_assert(P2MR_CONTROL_MAX_SIZE == 1 + 32 * 128);
static_assert(MAX_STACK_SIZE == 1000 && MAX_SCRIPT_ELEMENT_SIZE == 520 && MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE == 6000);
static_assert(VALIDATION_WEIGHT_OFFSET == 50 && VALIDATION_WEIGHT_PER_SIGOP_PASSED == 50);
static_assert(VALIDATION_WEIGHT_SHRINCS_STATEFUL == 75 && VALIDATION_WEIGHT_SHRINCS_STATELESS == 750);
static_assert(P2MR_PQC_KEY_SHRINCS == 0x01 && P2MR_PQC_KEY_HYBRID == 0x03 && P2MR_PQC_KEY_HYBRID_SECP256K1 == 0x07);
static_assert(P2MR_PQC_KEY_SHRINCS_SIZE == 1 + 48 && SHRINCS_TAPSCRIPT_PUBKEY_SIZE == 48);
static_assert(OP_CHECKSHRINCS == 0xd2 && OP_CHECKSHRINCSVERIFY == 0xd3 && OP_CHECKSHRINCSADD == 0xd4);
static_assert(p521::SIGNATURE_SIZE == 132);
constexpr size_t SCHNORR_SIZE{64};         // BIP 340
constexpr uint8_t SHRINCS_STATELESS{0xff}; // SHRINCS.md: indicator of a stateless signature
constexpr uint8_t ORACLE_MARK{0x01};       // second byte of the signatures OracleChecker accepts

/** The key types of the PQC leaf version: type byte and size. */
constexpr std::array<std::pair<uint8_t, size_t>, 3> PQC_KEYS{{
    {P2MR_PQC_KEY_SHRINCS, P2MR_PQC_KEY_SHRINCS_SIZE},
    {P2MR_PQC_KEY_HYBRID, P2MR_PQC_KEY_HYBRID_SIZE},
    {P2MR_PQC_KEY_HYBRID_SECP256K1, P2MR_PQC_KEY_HYBRID_SECP256K1_SIZE},
}};

/** One item of a generated leaf script. Run::Script runs the items, not the script bytes. */
struct Item {
    enum Kind : uint8_t {
        PUSH,      //!< push of data, minimally encoded or not
        OP,        //!< opcode op: one of those Run::Script implements, or an OP_SUCCESSx
        SKIPPED,   //!< any non-push opcode op, written inside OP_0 OP_IF ... OP_ENDIF
        TRUNCATED, //!< data is a push cut short; always the last item
    };
    Kind kind;
    uint8_t op{0};
    Bytes data{};
    bool minimal{true};
};

void AppendCompactSize(Bytes& out, uint64_t n)
{
    assert(n <= 0xffffffff);
    if (n < 253) {
        out.push_back(uint8_t(n));
    } else if (n <= 0xffff) {
        out.insert(out.end(), {253, uint8_t(n), uint8_t(n >> 8)});
    } else {
        out.insert(out.end(), {254, uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16), uint8_t(n >> 24)});
    }
}

size_t CompactSizeLength(uint64_t n)
{
    Bytes out;
    AppendCompactSize(out, n);
    return out.size();
}

/** A push of data: minimal as CheckMinimalPush requires, or with a longer encoding. */
void AppendPush(Bytes& out, const Bytes& data, bool minimal)
{
    const size_t n{data.size()};
    const bool small_number{n == 1 && ((data[0] >= 1 && data[0] <= 16) || data[0] == 0x81)};
    if (minimal && n == 0) {
        out.push_back(OP_0);
        return;
    }
    if (minimal && small_number) {
        out.push_back(data[0] == 0x81 ? uint8_t(OP_1NEGATE) : uint8_t(OP_1 + data[0] - 1));
        return;
    }
    if (n <= 75 && (minimal || small_number)) {
        out.push_back(uint8_t(n));
    } else if (n <= 75 || (minimal && n <= 0xff)) {
        out.insert(out.end(), {OP_PUSHDATA1, uint8_t(n)});
    } else if (n <= 0xff || (minimal && n <= 0xffff)) {
        out.insert(out.end(), {OP_PUSHDATA2, uint8_t(n), uint8_t(n >> 8)});
    } else {
        out.insert(out.end(), {OP_PUSHDATA4, uint8_t(n), uint8_t(n >> 8), uint8_t(n >> 16), uint8_t(n >> 24)});
    }
    out.insert(out.end(), data.begin(), data.end());
}

Bytes Encode(const std::vector<Item>& items)
{
    Bytes out;
    for (const Item& item : items) {
        switch (item.kind) {
        case Item::PUSH: AppendPush(out, item.data, item.minimal); break;
        case Item::OP:
        case Item::SKIPPED: out.push_back(item.op); break;
        case Item::TRUNCATED: out.insert(out.end(), item.data.begin(), item.data.end()); break;
        }
    }
    return out;
}

//
// The model: what VerifyScript must return for a spend of a witness v2 output.
//

struct Verdict {
    bool ok;
    ScriptError error;
};
constexpr Verdict PASS{true, SCRIPT_ERR_OK};
constexpr Verdict Fail(ScriptError error) { return {false, error}; }

enum class Leaf { TAPSCRIPT, PQC, ECC };

bool CastToBoolModel(const Bytes& v)
{
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] != 0 && !(i == v.size() - 1 && v[i] == 0x80)) return true;
    }
    return false;
}

/** A script number of at most 4 bytes, minimally encoded if required; nothing if invalid. */
std::optional<int64_t> NumModel(const Bytes& v, bool require_minimal)
{
    if (v.size() > 4) return std::nullopt;
    if (require_minimal && !v.empty() && (v.back() & 0x7f) == 0 && (v.size() == 1 || (v[v.size() - 2] & 0x80) == 0)) return std::nullopt;
    if (v.empty()) return 0;
    int64_t magnitude{0};
    for (size_t i = 0; i < v.size(); ++i) magnitude |= int64_t{i + 1 == v.size() ? uint8_t(v[i] & 0x7f) : v[i]} << (8 * i);
    return (v.back() & 0x80) ? -magnitude : magnitude;
}

Bytes NumBytesModel(int64_t value)
{
    Bytes out;
    uint64_t magnitude{value < 0 ? uint64_t(-value) : uint64_t(value)};
    for (; magnitude > 0; magnitude >>= 8) out.push_back(uint8_t(magnitude & 0xff));
    if (!out.empty() && (out.back() & 0x80)) {
        out.push_back(value < 0 ? 0x80 : 0x00);
    } else if (value < 0) {
        out.back() |= 0x80;
    }
    return out;
}

bool IsOpSuccessModel(uint8_t op)
{
    // BIP 342
    return op == 80 || op == 98 || (op >= 126 && op <= 129) || (op >= 131 && op <= 134) ||
           (op >= 137 && op <= 138) || (op >= 141 && op <= 142) || (op >= 149 && op <= 153) ||
           (op >= 187 && op <= 254);
}

bool IsCheckShrincs(uint8_t op) { return op == OP_CHECKSHRINCS || op == OP_CHECKSHRINCSVERIFY || op == OP_CHECKSHRINCSADD; }

uint256 TaggedHashModel(std::string_view tag, std::span<const unsigned char> data)
{
    unsigned char tag_hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(tag_hash);
    uint256 out;
    CSHA256().Write(tag_hash, sizeof(tag_hash)).Write(tag_hash, sizeof(tag_hash)).Write(data.data(), data.size()).Finalize(out.begin());
    return out;
}

/** The Merkle root that a control block and a script commit to (BIP 341, BIP 360). */
uint256 RootModel(const Bytes& control, const Bytes& script)
{
    Bytes leaf{uint8_t(control[0] & TAPROOT_LEAF_MASK)};
    AppendCompactSize(leaf, script.size());
    leaf.insert(leaf.end(), script.begin(), script.end());
    uint256 k{TaggedHashModel("TapLeaf", leaf)};
    for (size_t pos = P2MR_CONTROL_BASE_SIZE; pos + TAPROOT_CONTROL_NODE_SIZE <= control.size(); pos += TAPROOT_CONTROL_NODE_SIZE) {
        const std::span<const unsigned char> node{control.data() + pos, TAPROOT_CONTROL_NODE_SIZE};
        const std::span<const unsigned char> hash{k.begin(), k.end()};
        const auto [first, second]{std::ranges::lexicographical_compare(hash, node) ? std::pair{hash, node} : std::pair{node, hash}};
        Bytes branch{first.begin(), first.end()};
        branch.insert(branch.end(), second.begin(), second.end());
        k = TaggedHashModel("TapBranch", branch);
    }
    return k;
}

/** The size of a SHRINCS signature by its indicator byte (SHRINCS.md). */
size_t ShrincsSizeModel(uint8_t indicator)
{
    if (indicator == SHRINCS_STATELESS) return 5777;
    const size_t depth{size_t{SHRINCS_STATELESS} - indicator};
    return 1 + 16 + (std::min<size_t>(depth, 64) + 7) / 8 + 2 + 32 * 16 + 16 * depth;
}

/** The hash types of BIP 341, other than the implicit one. */
bool HashTypeModel(uint8_t hash_type) { return (hash_type >= 1 && hash_type <= 3) || (hash_type >= 0x81 && hash_type <= 0x83); }

/** The check of a non-empty signature for a key of a defined type: the error, or nothing if it is
 *  valid. Every part that OracleChecker does not accept is invalid. The order of the size and hash
 *  type checks, which only selects the error, follows the node; the documents do not fix it. */
std::optional<ScriptError> SigCheckModel(Leaf leaf, bool shrincs_opcode, std::span<const unsigned char> sig, const Bytes& key, bool oracle, bool no_output)
{
    // The hash type: SIGHASH_SINGLE needs an output at the input's index (BIP 341).
    const auto sighash_ok{[&](uint8_t hash_type) { return HashTypeModel(hash_type) && !((hash_type & 3) == SIGHASH_SINGLE && no_output); }};
    const auto valid{[&](size_t offset) { return oracle && sig[offset + 1] == ORACLE_MARK; }};
    if (shrincs_opcode) {
        const size_t size{ShrincsSizeModel(sig[0])};
        if (sig.size() != size && sig.size() != size + 1) return SCRIPT_ERR_SHRINCS_SIG_SIZE;
        if (sig.size() == size + 1 && !sighash_ok(sig.back())) return SCRIPT_ERR_SHRINCS_SIG_HASHTYPE;
        if (!valid(0)) return SCRIPT_ERR_SHRINCS_SIG;
        return std::nullopt;
    }
    // The parts are checked in order: BIP 340 over secp256k1, then P-521, then SHRINCS.
    bool secp256k1{false}, p521{false}, shrincs{false};
    switch (leaf) {
    case Leaf::TAPSCRIPT:
        if (sig.size() != SCHNORR_SIZE && sig.size() != SCHNORR_SIZE + 1) return SCRIPT_ERR_SCHNORR_SIG_SIZE;
        if (sig.size() == SCHNORR_SIZE + 1 && !sighash_ok(sig.back())) return SCRIPT_ERR_SCHNORR_SIG_HASHTYPE;
        if (!valid(0)) return SCRIPT_ERR_SCHNORR_SIG;
        return std::nullopt;
    case Leaf::ECC: {
        secp256k1 = key.size() == P2MR_ECC_KEY_HYBRID_SECP256K1_SIZE;
        p521 = true;
        const size_t size{(secp256k1 ? SCHNORR_SIZE : 0) + p521::SIGNATURE_SIZE};
        if (sig.size() != size && sig.size() != size + 1) return SCRIPT_ERR_P2MR_SIG_SIZE;
        if (sig.size() == size + 1 && !sighash_ok(sig.back())) return SCRIPT_ERR_SCHNORR_SIG_HASHTYPE;
        break;
    }
    case Leaf::PQC: {
        // The hash type is required, as signatures vary in size.
        if (sig.back() == SIGHASH_DEFAULT) return SCRIPT_ERR_SCHNORR_SIG_HASHTYPE;
        secp256k1 = key[0] == P2MR_PQC_KEY_HYBRID_SECP256K1;
        p521 = secp256k1 || key[0] == P2MR_PQC_KEY_HYBRID;
        shrincs = true;
        const size_t ecc_size{(secp256k1 ? SCHNORR_SIZE : 0) + (p521 ? p521::SIGNATURE_SIZE : 0)};
        const size_t shrincs_size{sig.size() - 1 - std::min(sig.size() - 1, ecc_size)};
        const bool shrincs_size_ok{shrincs_size == ShrincsSizeModel(SHRINCS_STATELESS) ||
                                   (shrincs_size >= ShrincsSizeModel(SHRINCS_STATELESS - 1) && shrincs_size <= ShrincsSizeModel(0))};
        if (sig.size() - 1 < ecc_size || !shrincs_size_ok) return SCRIPT_ERR_P2MR_SIG_SIZE;
        if (!sighash_ok(sig.back())) return SCRIPT_ERR_SCHNORR_SIG_HASHTYPE;
        break;
    }
    }
    size_t offset{0};
    if (secp256k1) {
        if (!valid(offset)) return SCRIPT_ERR_P2MR_SECP256K1_SIG;
        offset += SCHNORR_SIZE;
    }
    if (p521) {
        if (!valid(offset)) return SCRIPT_ERR_P521_SIG;
        offset += p521::SIGNATURE_SIZE;
    }
    if (shrincs && !valid(offset)) return SCRIPT_ERR_SHRINCS_SIG;
    return std::nullopt;
}

/** The state of a leaf script run by the model. */
struct Run {
    Leaf leaf;
    script_verify_flags flags;
    bool oracle;     //!< whether OracleChecker accepts signatures with ORACLE_MARK
    bool no_output;  //!< whether the transaction has no output
    int64_t budget;  //!< validation weight left
    int64_t charged{0};

    bool Flag(script_verify_flag_name f) const { return bool(flags & f); }

    std::optional<Verdict> Charge(int64_t weight)
    {
        budget -= weight;
        charged += weight;
        if (budget < 0) return Fail(SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        return std::nullopt;
    }

    /** OP_CHECKSIG* (BIP 342, doc/p2mr-pqc.md) and OP_CHECKSHRINCS* (bip-checkshrincs). Sets
     *  success, and returns a verdict if the script fails there. */
    std::optional<Verdict> CheckSig(bool shrincs_opcode, const Bytes& sig, const Bytes& key, bool& success)
    {
        success = !sig.empty();
        bool defined{false};
        if (shrincs_opcode) {
            // The empty key comes first, and only a SHRINCS key is charged.
            if (key.empty()) return Fail(SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);
            defined = key.size() == SHRINCS_TAPSCRIPT_PUBKEY_SIZE;
            if (defined && success) {
                if (auto stop{Charge(sig[0] == SHRINCS_STATELESS ? VALIDATION_WEIGHT_SHRINCS_STATELESS : VALIDATION_WEIGHT_SHRINCS_STATEFUL)}) return stop;
            }
        } else {
            // Every non-empty signature is charged, before the key is looked at.
            if (success) {
                if (auto stop{Charge(VALIDATION_WEIGHT_PER_SIGOP_PASSED)}) return stop;
            }
            if (key.empty()) return Fail(SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);
            switch (leaf) {
            case Leaf::TAPSCRIPT: defined = key.size() == 32; break;
            case Leaf::ECC: defined = key.size() == P2MR_ECC_KEY_SIZE || key.size() == P2MR_ECC_KEY_HYBRID_SECP256K1_SIZE; break;
            case Leaf::PQC:
                // A defined type byte with another size fails, even with an empty signature.
                for (const auto& [type, size] : PQC_KEYS) {
                    if (key[0] != type) continue;
                    if (key.size() != size) return Fail(SCRIPT_ERR_P2MR_PUBKEY_SIZE);
                    defined = true;
                }
                break;
            }
        }
        if (!defined) {
            if (Flag(SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE)) return Fail(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        } else if (success) {
            if (const auto error{SigCheckModel(leaf, shrincs_opcode, sig, key, oracle, no_output)}) return Fail(*error);
        }
        return std::nullopt;
    }

    /** Run the items on stack. Nothing if the script would execute an opcode the model does not know. */
    std::optional<Verdict> Script(const std::vector<Item>& items, std::vector<Bytes> stack)
    {
        const bool tapscript{leaf == Leaf::TAPSCRIPT};
        const size_t max_element{leaf == Leaf::PQC ? MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE : MAX_SCRIPT_ELEMENT_SIZE};
        const bool require_minimal{Flag(SCRIPT_VERIFY_MINIMALDATA)};
        // Before the script runs: a parse failure fails it, an OP_SUCCESSx ends it with success,
        // whichever comes first. OP_CHECKSHRINCS* are OP_SUCCESSx except in tapscript under
        // SCRIPT_VERIFY_CHECKSHRINCS, where they lift the element size limit of the initial stack.
        bool large{false};
        for (const Item& item : items) {
            if (item.kind == Item::TRUNCATED) return Fail(SCRIPT_ERR_BAD_OPCODE);
            if (item.kind == Item::PUSH) continue;
            if (tapscript && Flag(SCRIPT_VERIFY_CHECKSHRINCS) && IsCheckShrincs(item.op)) {
                large = true;
            } else if (IsOpSuccessModel(item.op)) {
                if (Flag(SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS)) return Fail(SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
                return PASS;
            }
        }
        if (stack.size() > MAX_STACK_SIZE) return Fail(SCRIPT_ERR_STACK_SIZE);
        if (!large) {
            for (const Bytes& element : stack) {
                if (element.size() > max_element) return Fail(SCRIPT_ERR_PUSH_SIZE);
            }
        }
        // Only tapscript has large elements: no opcode may copy one, and the script may not return one.
        const auto is_large{[&](const Bytes& v) { return tapscript && v.size() > MAX_SCRIPT_ELEMENT_SIZE; }};

        std::vector<Bytes> altstack;
        std::vector<bool> conditions;
        const auto top{[&](size_t i) -> Bytes& { return stack[stack.size() - i]; }};
        for (const Item& item : items) {
            const bool executing{std::find(conditions.begin(), conditions.end(), false) == conditions.end()};
            if (item.kind == Item::PUSH) {
                if (item.data.size() > max_element) return Fail(SCRIPT_ERR_PUSH_SIZE);
                if (executing && require_minimal && !item.minimal) return Fail(SCRIPT_ERR_MINIMALDATA);
                if (executing) stack.push_back(item.data);
            } else if (item.kind == Item::SKIPPED) {
                // OP_VERIF and OP_VERNOTIF fail even where nothing executes.
                if (item.op == OP_VERIF || item.op == OP_VERNOTIF) return Fail(SCRIPT_ERR_BAD_OPCODE);
                if (executing) return std::nullopt;
            } else if (item.op == OP_IF || item.op == OP_NOTIF) {
                bool value{false};
                if (executing) {
                    if (stack.empty()) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    // Minimal IF is a consensus rule in every leaf version here.
                    if (top(1).size() > 1 || (top(1).size() == 1 && top(1)[0] != 1)) return Fail(SCRIPT_ERR_TAPSCRIPT_MINIMALIF);
                    value = (top(1).size() == 1) == (item.op == OP_IF);
                    stack.pop_back();
                }
                conditions.push_back(value);
            } else if (item.op == OP_ELSE || item.op == OP_ENDIF) {
                if (conditions.empty()) return Fail(SCRIPT_ERR_UNBALANCED_CONDITIONAL);
                if (item.op == OP_ELSE) {
                    conditions.back() = !conditions.back();
                } else {
                    conditions.pop_back();
                }
            } else if (executing) {
                const auto need{[&](size_t n) { return stack.size() >= n; }};
                switch (item.op) {
                case OP_NOP:
                case OP_CODESEPARATOR:
                    break;
                case OP_NOP1:
                case OP_NOP10:
                    if (Flag(SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS)) return Fail(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);
                    break;
                case OP_RETURN:
                    return Fail(SCRIPT_ERR_OP_RETURN);
                case OP_INVALIDOPCODE:
                    return Fail(SCRIPT_ERR_BAD_OPCODE);
                case OP_DROP:
                    if (!need(1)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    stack.pop_back();
                    break;
                case OP_2DROP:
                    if (!need(2)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    stack.resize(stack.size() - 2);
                    break;
                case OP_2SWAP:
                    if (!need(4)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    std::rotate(stack.end() - 4, stack.end() - 2, stack.end());
                    break;
                case OP_2ROT:
                    // A move, which large elements may make.
                    if (!need(6)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    std::rotate(stack.end() - 6, stack.end() - 4, stack.end());
                    break;
                case OP_SIZE:
                    if (!need(1)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    stack.push_back(NumBytesModel(int64_t(top(1).size())));
                    break;
                case OP_DEPTH:
                    stack.push_back(NumBytesModel(int64_t(stack.size())));
                    break;
                case OP_EQUAL:
                case OP_EQUALVERIFY: {
                    if (!need(2)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    const bool equal{top(2) == top(1)};
                    stack.resize(stack.size() - 2);
                    if (item.op == OP_EQUALVERIFY && !equal) return Fail(SCRIPT_ERR_EQUALVERIFY);
                    if (item.op == OP_EQUAL) stack.push_back(equal ? Bytes{1} : Bytes{});
                    break;
                }
                case OP_SHA256: {
                    if (!need(1)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    Bytes hash(CSHA256::OUTPUT_SIZE);
                    CSHA256().Write(top(1).data(), top(1).size()).Finalize(hash.data());
                    top(1) = std::move(hash);
                    break;
                }
                case OP_NIP:
                    if (!need(2)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    stack.erase(stack.end() - 2);
                    break;
                case OP_SWAP:
                    if (!need(2)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    std::swap(top(2), top(1));
                    break;
                case OP_ROT:
                    if (!need(3)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    std::rotate(stack.end() - 3, stack.end() - 2, stack.end());
                    break;
                case OP_TOALTSTACK:
                    if (!need(1)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    altstack.push_back(std::move(top(1)));
                    stack.pop_back();
                    break;
                case OP_FROMALTSTACK:
                    if (altstack.empty()) return Fail(SCRIPT_ERR_INVALID_ALTSTACK_OPERATION);
                    stack.push_back(std::move(altstack.back()));
                    altstack.pop_back();
                    break;
                case OP_DUP:
                case OP_OVER:
                case OP_TUCK:
                case OP_2DUP:
                case OP_3DUP:
                case OP_2OVER:
                case OP_IFDUP: {
                    // Copies: (depth of the first element copied, number copied).
                    const auto [from, count]{item.op == OP_DUP ? std::pair{1, 1} : item.op == OP_OVER ? std::pair{2, 1} : item.op == OP_TUCK ? std::pair{1, 1} :
                                             item.op == OP_2DUP ? std::pair{2, 2} : item.op == OP_3DUP ? std::pair{3, 3} : item.op == OP_2OVER ? std::pair{4, 2} : std::pair{1, 1}};
                    const size_t depth{item.op == OP_TUCK ? 2U : size_t(from)};
                    if (!need(depth)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    if (item.op == OP_IFDUP && !CastToBoolModel(top(1))) break;
                    std::vector<Bytes> copies(stack.end() - from, stack.end() - from + count);
                    if (std::ranges::any_of(copies, is_large)) return Fail(SCRIPT_ERR_LARGE_ELEMENT);
                    if (item.op == OP_TUCK) {
                        stack.insert(stack.end() - 2, copies[0]);
                    } else {
                        stack.insert(stack.end(), copies.begin(), copies.end());
                    }
                    break;
                }
                case OP_PICK:
                case OP_ROLL: {
                    if (!need(2)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    const auto n{NumModel(top(1), require_minimal)};
                    if (!n) return Fail(SCRIPT_ERR_SCRIPTNUM);
                    stack.pop_back();
                    if (*n < 0 || *n >= int64_t(stack.size())) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    Bytes picked{top(size_t(*n) + 1)};
                    if (item.op == OP_ROLL) {
                        stack.erase(stack.end() - *n - 1);
                    } else if (is_large(picked)) {
                        return Fail(SCRIPT_ERR_LARGE_ELEMENT);
                    }
                    stack.push_back(std::move(picked));
                    break;
                }
                case OP_VERIFY:
                    if (!need(1)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    if (!CastToBoolModel(top(1))) return Fail(SCRIPT_ERR_VERIFY);
                    stack.pop_back();
                    break;
                case OP_CHECKMULTISIG:
                case OP_CHECKMULTISIGVERIFY:
                    return Fail(SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG);
                case OP_CHECKSIG:
                case OP_CHECKSIGVERIFY:
                case OP_CHECKSHRINCS:
                case OP_CHECKSHRINCSVERIFY: {
                    if (!need(2)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    const bool shrincs_opcode{IsCheckShrincs(item.op)};
                    bool success;
                    if (auto stop{CheckSig(shrincs_opcode, top(2), top(1), success)}) return stop;
                    stack.resize(stack.size() - 2);
                    if (item.op == OP_CHECKSIGVERIFY && !success) return Fail(SCRIPT_ERR_CHECKSIGVERIFY);
                    if (item.op == OP_CHECKSHRINCSVERIFY && !success) return Fail(SCRIPT_ERR_CHECKSHRINCSVERIFY);
                    if (item.op == OP_CHECKSIG || item.op == OP_CHECKSHRINCS) stack.push_back(success ? Bytes{1} : Bytes{});
                    break;
                }
                case OP_CHECKSIGADD:
                case OP_CHECKSHRINCSADD: {
                    if (!need(3)) return Fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
                    const auto num{NumModel(top(2), require_minimal)};
                    if (!num) return Fail(SCRIPT_ERR_SCRIPTNUM);
                    bool success;
                    if (auto stop{CheckSig(item.op == OP_CHECKSHRINCSADD, top(3), top(1), success)}) return stop;
                    stack.resize(stack.size() - 3);
                    stack.push_back(NumBytesModel(*num + success));
                    break;
                }
                default:
                    return std::nullopt;
                }
            }
            if (stack.size() + altstack.size() > MAX_STACK_SIZE) return Fail(SCRIPT_ERR_STACK_SIZE);
        }
        if (!conditions.empty()) return Fail(SCRIPT_ERR_UNBALANCED_CONDITIONAL);
        if (stack.size() != 1) return Fail(SCRIPT_ERR_CLEANSTACK);
        if (is_large(stack.back())) return Fail(SCRIPT_ERR_LARGE_ELEMENT);
        if (!CastToBoolModel(stack.back())) return Fail(SCRIPT_ERR_EVAL_FALSE);
        return PASS;
    }
};

/** A generated spend: the output's witness program, whether it is wrapped in P2SH, the witness, and
 *  the transaction's shape. items is the script that encoded is made of, if the generator wrote one. */
struct Spend {
    Bytes program;
    bool p2sh{false};
    std::vector<Bytes> witness;
    std::optional<std::vector<Item>> items;
    Bytes encoded;
    bool oracle{false};
    bool no_output{false};
};

int64_t SerializedSize(const std::vector<Bytes>& witness)
{
    size_t size{CompactSizeLength(witness.size())};
    for (const Bytes& element : witness) size += CompactSizeLength(element.size()) + element.size();
    return int64_t(size);
}

/** The verdict, or nothing if the spend runs a script the generator did not write. If budget is
 *  given, it replaces the validation weight budget; charged gets the weight charged. */
std::optional<Verdict> Predict(const Spend& spend, script_verify_flags flags, std::optional<int64_t> budget = {}, int64_t* charged = nullptr)
{
    // The scriptPubKey (or P2SH redeem script) OP_2 <program> leaves the program on top.
    if (!CastToBoolModel(spend.program)) return Fail(SCRIPT_ERR_EVAL_FALSE);
    if (spend.p2sh || spend.program.size() != WITNESS_V2_P2MR_SIZE || !(flags & SCRIPT_VERIFY_P2MR)) {
        // A witness program left for future soft forks (BIP 141).
        if (flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM) return Fail(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
        return PASS;
    }
    std::vector<Bytes> stack{spend.witness};
    if (stack.empty()) return Fail(SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY);
    if (stack.size() < 2) return Fail(SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    if (!stack.back().empty() && stack.back()[0] == ANNEX_TAG) {
        // As in BIP 341 the annex may follow a single element, but P2MR has no key path.
        if (stack.size() == 2) return Fail(SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
        stack.pop_back();
    }
    const Bytes control{stack.back()};
    stack.pop_back();
    const Bytes script{stack.back()};
    stack.pop_back();
    if (control.size() < P2MR_CONTROL_BASE_SIZE || control.size() > P2MR_CONTROL_MAX_SIZE ||
        (control.size() - P2MR_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE != 0) {
        return Fail(SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    }
    if (!(control[0] & 1)) return Fail(SCRIPT_ERR_P2MR_CONTROL_BIT);
    if (!std::ranges::equal(RootModel(control, script), spend.program)) return Fail(SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

    const uint8_t version{uint8_t(control[0] & TAPROOT_LEAF_MASK)};
    Leaf leaf;
    if (version == TAPROOT_LEAF_TAPSCRIPT && (flags & SCRIPT_VERIFY_P2MR_TAPSCRIPT)) {
        // HashCover: tapscript at every depth, including a tree of one leaf.
        leaf = Leaf::TAPSCRIPT;
    } else if (control.size() == P2MR_CONTROL_BASE_SIZE) {
        // A tree of one leaf is anyone-can-spend, left for upgrades.
        if (flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION) return Fail(SCRIPT_ERR_DISCOURAGE_P2MR_DEPTH_ZERO);
        return PASS;
    } else if (version == P2MR_LEAF_PQC) {
        leaf = Leaf::PQC;
    } else if (version == P2MR_LEAF_ECC) {
        if (flags & SCRIPT_VERIFY_P2MR_ECC_DISABLED) return Fail(SCRIPT_ERR_P2MR_ECC_DISABLED);
        leaf = Leaf::ECC;
    } else {
        if (flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION) return Fail(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
        return PASS;
    }
    if (!spend.items || script != spend.encoded) return std::nullopt;
    // The validation weight budget: the serialized size of the whole witness, plus the offset.
    Run run{leaf, flags, spend.oracle, spend.no_output, budget.value_or(SerializedSize(spend.witness) + VALIDATION_WEIGHT_OFFSET)};
    const auto verdict{run.Script(*spend.items, std::move(stack))};
    if (charged) *charged = run.charged;
    return verdict;
}

/** Accepts, if enabled, each part of a signature whose second byte is ORACLE_MARK as valid, and
 *  verifies the others. Everything else in the checks runs as it is: sizes, hash types, signature
 *  messages and the order of the parts. This reaches what follows a valid part, which random
 *  signatures never pass. */
class OracleChecker : public TransactionSignatureChecker
{
    bool m_enabled;

    bool Marked(std::span<const unsigned char> sig) const { return m_enabled && sig.size() > 1 && sig[1] == ORACLE_MARK; }

protected:
    bool VerifySchnorrSignature(std::span<const unsigned char> sig, const XOnlyPubKey& pubkey, const uint256& sighash) const override
    {
        return Marked(sig) || TransactionSignatureChecker::VerifySchnorrSignature(sig, pubkey, sighash);
    }
    bool VerifyP521SchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, std::span<const unsigned char> msg) const override
    {
        return Marked(sig) || TransactionSignatureChecker::VerifyP521SchnorrSignature(sig, pubkey, msg);
    }
    bool VerifyShrincsSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, std::span<const unsigned char> msg) const override
    {
        return Marked(sig) || TransactionSignatureChecker::VerifyShrincsSignature(sig, pubkey, msg);
    }
    bool VerifyShrincsTapscriptSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, const uint256& sighash) const override
    {
        return Marked(sig) || TransactionSignatureChecker::VerifyShrincsTapscriptSignature(sig, pubkey, sighash);
    }

public:
    OracleChecker(bool enabled, const CTransaction* tx, const CAmount& amount, const PrecomputedTransactionData& txdata)
        : TransactionSignatureChecker{tx, 0, amount, txdata, MissingDataBehavior::ASSERT_FAIL}, m_enabled{enabled} {}
};

//
// The generator. When the input runs out, FuzzedDataProvider returns the minimum of each range,
// so 0 is the common choice and the maximum the rare one.
//

/** What the leaf version and the flags allow, for generating what the leaf can run. */
struct Context {
    size_t max_element;  //!< the element size limit of the leaf
    bool checkshrincs;   //!< whether OP_CHECKSHRINCS* run (tapscript under SCRIPT_VERIFY_CHECKSHRINCS)
    std::vector<int> signatures; //!< the signature layouts of the leaf, as indices into LAYOUTS
};

/** Signature layouts: the sizes of the parts before the SHRINCS one (0 for a SHRINCS signature
 *  alone), and whether a SHRINCS signature follows. */
constexpr std::array<std::pair<std::array<size_t, 2>, bool>, 6> LAYOUTS{{
    {{SCHNORR_SIZE, 0}, false},               // BIP 340
    {{p521::SIGNATURE_SIZE, 0}, false},       // P-521
    {{SCHNORR_SIZE, p521::SIGNATURE_SIZE}, false},
    {{0, 0}, true},                           // SHRINCS
    {{p521::SIGNATURE_SIZE, 0}, true},
    {{SCHNORR_SIZE, p521::SIGNATURE_SIZE}, true},
}};

/** A stack element or pushed value, favouring sizes at the limits. */
Bytes GenElement(FuzzedDataProvider& fdp, InsecureRandomContext& rng, const Context& ctx)
{
    size_t size;
    switch (fdp.ConsumeIntegralInRange(0, 7)) {
    case 0: size = fdp.ConsumeIntegralInRange<size_t>(2, 80); break;
    case 1: return {};
    case 2: return {1};
    case 3: return {fdp.ConsumeIntegral<uint8_t>()};
    case 4: size = ctx.max_element + (fdp.ConsumeIntegralInRange(0, 3) == 3); break;
    case 5: size = MAX_SCRIPT_ELEMENT_SIZE + fdp.ConsumeIntegralInRange<size_t>(0, 1); break;
    case 6: size = fdp.ConsumeIntegralInRange<size_t>(0, ctx.max_element); break;
    default: size = fdp.ConsumeIntegralInRange<size_t>(0, MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE + 1000); break;
    }
    if (fdp.ConsumeBool()) return Bytes(size, fdp.ConsumeIntegral<uint8_t>());
    return rng.randbytes<unsigned char>(size);
}

/** A public key: of a defined type of one of the leaf versions, a type byte with another size,
 *  empty, or of any size. */
Bytes GenKey(FuzzedDataProvider& fdp, InsecureRandomContext& rng)
{
    const std::array<std::pair<int, size_t>, 9> keys{{
        {PQC_KEYS[0].first, PQC_KEYS[0].second}, {PQC_KEYS[1].first, PQC_KEYS[1].second}, {PQC_KEYS[2].first, PQC_KEYS[2].second},
        {-1, P2MR_ECC_KEY_SIZE}, {-1, P2MR_ECC_KEY_HYBRID_SECP256K1_SIZE},
        {-1, 32}, {-1, SHRINCS_TAPSCRIPT_PUBKEY_SIZE}, {-1, 0}, {-1, 1},
    }};
    auto [type, size]{keys[fdp.ConsumeIntegralInRange<size_t>(0, keys.size() - 1)]};
    switch (fdp.ConsumeIntegralInRange(0, 3)) {
    case 2: size = fdp.ConsumeIntegralInRange<size_t>(1, 160); break;
    case 3: if (size > 0 && fdp.ConsumeBool()) { --size; } else { ++size; } break;
    default: break;
    }
    Bytes key{rng.randbytes<unsigned char>(size)};
    if (!key.empty()) {
        if (type >= 0) {
            key[0] = uint8_t(type);
        } else if (fdp.ConsumeBool()) {
            key[0] = fdp.ConsumeIntegral<uint8_t>();
        }
    }
    return key;
}

/** A signature in one of the layouts of the leaf (or any), maybe with a hash type byte, with
 *  parts marked for OracleChecker; or of any size. */
Bytes GenSignature(FuzzedDataProvider& fdp, InsecureRandomContext& rng, const Context& ctx)
{
    const uint8_t indicator{fdp.ConsumeBool() ? fdp.ConsumeIntegral<uint8_t>() : SHRINCS_STATELESS};
    const int choice{fdp.ConsumeIntegralInRange(0, int(ctx.signatures.size()) + 1)};
    if (choice > int(ctx.signatures.size())) {
        // Any size, starting with the indicator.
        Bytes sig{rng.randbytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(1, MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE))};
        sig[0] = indicator;
        return sig;
    }
    const auto& [ecc, shrincs]{LAYOUTS[choice < int(ctx.signatures.size()) ? ctx.signatures[choice] : fdp.ConsumeIntegralInRange<size_t>(0, LAYOUTS.size() - 1)]};
    const size_t shrincs_size{shrincs ? ShrincsSizeModel(indicator) : 0};
    const bool hash_type{fdp.ConsumeBool()};
    Bytes sig{rng.randbytes<unsigned char>(ecc[0] + ecc[1] + shrincs_size + hash_type)};
    // The indicator of a SHRINCS signature; first in every layout, which OP_CHECKSHRINCS* charge by.
    sig[0] = indicator;
    if (shrincs) sig[ecc[0] + ecc[1]] = indicator;
    for (const size_t offset : {size_t{0}, ecc[0], ecc[0] + ecc[1]}) {
        if (offset + 1 < sig.size() && fdp.ConsumeIntegralInRange(0, 3) != 3) sig[offset + 1] = ORACLE_MARK;
    }
    if (hash_type) {
        const std::array<uint8_t, 8> hash_types{SIGHASH_ALL, SIGHASH_DEFAULT, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                                                SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, 0x04, 0x84};
        sig.back() = hash_types[fdp.ConsumeIntegralInRange<size_t>(0, hash_types.size() - 1)];
    }
    return sig;
}

uint8_t GenOpcode(FuzzedDataProvider& fdp, bool (*accept)(uint8_t))
{
    for (int op{fdp.ConsumeIntegral<uint8_t>()};; op = (op + 1) % 256) {
        if (accept(uint8_t(op))) return uint8_t(op);
    }
}

void GenItems(FuzzedDataProvider& fdp, InsecureRandomContext& rng, const Context& ctx, std::vector<Item>& items)
{
    static constexpr std::array<uint8_t, 39> OPS{
        OP_NOP, OP_NOP1, OP_NOP10, OP_CODESEPARATOR, OP_RETURN, OP_INVALIDOPCODE, OP_DROP, OP_2DROP, OP_DUP, OP_NIP, OP_OVER,
        OP_PICK, OP_ROLL, OP_ROT, OP_SWAP, OP_TUCK, OP_2DUP, OP_3DUP, OP_2OVER, OP_2SWAP, OP_2ROT, OP_IFDUP, OP_SIZE, OP_DEPTH,
        OP_EQUAL, OP_EQUALVERIFY, OP_SHA256, OP_TOALTSTACK, OP_FROMALTSTACK, OP_VERIFY, OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF,
        OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY};
    // OP_CHECKSHRINCS* only run in tapscript under SCRIPT_VERIFY_CHECKSHRINCS; elsewhere they are
    // OP_SUCCESSx, which end the script before it runs, so they are rare there.
    const auto checkshrincs{[&]() { return ctx.checkshrincs || fdp.ConsumeIntegralInRange(0, 7) == 7; }};
    const int count{fdp.ConsumeIntegralInRange(0, 24)};
    for (int i = 0; i < count && fdp.remaining_bytes() > 0; ++i) {
        switch (fdp.ConsumeIntegralInRange(0, 31)) {
        case 0: case 1: case 2: case 3:
            items.push_back({Item::PUSH, 0, GenElement(fdp, rng, ctx), fdp.ConsumeIntegralInRange(0, 7) != 7});
            break;
        case 4: case 5: items.push_back({Item::PUSH, 0, GenKey(fdp, rng)}); break;
        case 6: case 7: items.push_back({Item::PUSH, 0, GenSignature(fdp, rng, ctx)}); break;
        case 8: case 9: items.push_back({Item::PUSH, 0, {uint8_t(fdp.ConsumeIntegralInRange(0, 4))}}); break; // a PICK or ROLL depth
        case 10: case 11:
            if (checkshrincs()) items.push_back({Item::OP, uint8_t(OP_CHECKSHRINCS + fdp.ConsumeIntegralInRange(0, 2))});
            break;
        case 12: case 13: {
            // Checks of the signature on top of the stack against one key, to spend the
            // validation weight budget.
            const Bytes key{GenKey(fdp, rng)};
            const uint8_t op{fdp.ConsumeBool() && checkshrincs() ? uint8_t(OP_CHECKSHRINCSVERIFY) : uint8_t(OP_CHECKSIGVERIFY)};
            for (int n{fdp.ConsumeIntegralInRange(1, 40)}; n > 0; --n) {
                items.insert(items.end(), {{Item::OP, OP_DUP}, {Item::PUSH, 0, key}, {Item::OP, op}});
            }
            break;
        }
        case 14: {
            // Any opcode in a branch that does not run: OP_VERIF and OP_VERNOTIF fail there,
            // OP_SUCCESSx end the script and OP_CHECKSHRINCS* may lift the element size limit.
            const uint8_t op{GenOpcode(fdp, [](uint8_t op) { return op > OP_PUSHDATA4 && op != OP_IF && op != OP_NOTIF && op != OP_ELSE && op != OP_ENDIF; })};
            if ((!IsOpSuccessModel(op) && !IsCheckShrincs(op)) || fdp.ConsumeIntegralInRange(0, 7) == 7) {
                items.insert(items.end(), {{Item::PUSH}, {Item::OP, OP_IF}, {Item::SKIPPED, op}, {Item::OP, OP_ENDIF}});
            }
            break;
        }
        case 15:
            if (fdp.ConsumeIntegralInRange(0, 3) == 3) items.push_back({Item::OP, GenOpcode(fdp, IsOpSuccessModel)});
            break;
        default: items.push_back({Item::OP, OPS[fdp.ConsumeIntegralInRange<size_t>(0, OPS.size() - 1)]}); break;
        }
    }
    if (fdp.ConsumeIntegralInRange(0, 31) == 31) {
        // A push that runs past the end of the script.
        const std::array<Bytes, 5> cuts{{{5, 0}, {OP_PUSHDATA1}, {OP_PUSHDATA1, 2, 0}, {OP_PUSHDATA2, 1}, {OP_PUSHDATA4, 0, 0}}};
        items.push_back({Item::TRUNCATED, 0, cuts[fdp.ConsumeIntegralInRange<size_t>(0, cuts.size() - 1)]});
    }
}

/** An annex whose size puts the validation weight budget at target, if one can. */
std::optional<Bytes> AnnexForBudget(const std::vector<Bytes>& witness, int64_t target)
{
    std::vector<Bytes> with{witness};
    with.emplace_back();
    const int64_t need{target - VALIDATION_WEIGHT_OFFSET - SerializedSize(with)}; // CompactSize(size) + size - 1
    for (int64_t size{std::max<int64_t>(1, need - 4)}; size <= need + 1; ++size) {
        if (int64_t(CompactSizeLength(uint64_t(size))) + size == need + 1) {
            Bytes annex(size_t(size), 0);
            annex[0] = ANNEX_TAG;
            return annex;
        }
    }
    return std::nullopt;
}

Spend GenSpend(FuzzedDataProvider& fdp, script_verify_flags flags)
{
    // Siblings, keys and the contents of elements come from a generator seeded by the input.
    InsecureRandomContext rng{fdp.ConsumeIntegral<uint64_t>()};
    Spend spend;
    spend.oracle = fdp.ConsumeBool();
    spend.no_output = fdp.ConsumeIntegralInRange(0, 7) == 7;
    const std::array<uint8_t, 4> versions{P2MR_LEAF_PQC, P2MR_LEAF_ECC, TAPROOT_LEAF_TAPSCRIPT, uint8_t(fdp.ConsumeIntegral<uint8_t>() & TAPROOT_LEAF_MASK)};
    const uint8_t version{versions[fdp.ConsumeIntegralInRange<size_t>(0, versions.size() - 1)]};
    const bool control_bit{fdp.ConsumeIntegralInRange(0, 15) != 15};
    size_t depth;
    switch (fdp.ConsumeIntegralInRange(0, 15)) {
    case 15: depth = 0; break;
    case 14: depth = TAPROOT_CONTROL_MAX_NODE_COUNT + fdp.ConsumeIntegralInRange<size_t>(0, 1); break;
    case 13: depth = fdp.ConsumeIntegralInRange<size_t>(0, TAPROOT_CONTROL_MAX_NODE_COUNT + 1); break;
    default: depth = fdp.ConsumeIntegralInRange<size_t>(1, 4); break;
    }
    const int change{fdp.ConsumeIntegralInRange(0, 39)};
    const int annex_mode{fdp.ConsumeIntegralInRange(0, 7)}; // 7: an annex; 6 and 5: one that sets the budget
    const bool truncate{fdp.ConsumeIntegralInRange(0, 15) == 15};
    spend.p2sh = fdp.ConsumeIntegralInRange(0, 15) == 15;

    // The leaf: its script and the initial stack, generated for what the leaf runs.
    Context ctx;
    ctx.checkshrincs = version == TAPROOT_LEAF_TAPSCRIPT && (flags & SCRIPT_VERIFY_P2MR_TAPSCRIPT) && (flags & SCRIPT_VERIFY_CHECKSHRINCS);
    ctx.max_element = version == P2MR_LEAF_PQC || ctx.checkshrincs ? MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE : MAX_SCRIPT_ELEMENT_SIZE;
    ctx.signatures = version == P2MR_LEAF_PQC ? std::vector{3, 4, 5} : version == P2MR_LEAF_ECC ? std::vector{1, 2} : std::vector{0, 3};
    std::vector<Bytes> stack;
    if (fdp.ConsumeIntegralInRange(0, 15) == 15) {
        // Around the limit on the number of stack elements.
        stack.resize(MAX_STACK_SIZE - 1 + fdp.ConsumeIntegralInRange<size_t>(0, 2));
    }
    for (int n{fdp.ConsumeIntegralInRange(0, 6)}; n > 0; --n) stack.push_back(fdp.ConsumeBool() ? GenSignature(fdp, rng, ctx) : GenElement(fdp, rng, ctx));
    if (fdp.ConsumeIntegralInRange(0, 15) == 15) {
        spend.encoded = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 64));
    } else {
        spend.items.emplace();
        GenItems(fdp, rng, ctx, *spend.items);
        spend.encoded = Encode(*spend.items);
    }
    Bytes script{spend.encoded};

    // The control block: version and the bit that must be set, then the Merkle path. The output
    // commits to the leaf, then may be changed.
    Bytes control{uint8_t(version | control_bit)};
    for (size_t i = 0; i < depth; ++i) {
        const uint256 node{rng.rand256()};
        control.insert(control.end(), node.begin(), node.end());
    }
    const uint256 root{RootModel(control, script)};
    spend.program.assign(root.begin(), root.end());
    const auto flip{[&](Bytes& v, size_t from) {
        if (v.size() > from) v[from + rng.randrange(v.size() - from)] ^= uint8_t(1U << rng.randrange(8));
    }};
    const size_t nodes{(control.size() - P2MR_CONTROL_BASE_SIZE) / TAPROOT_CONTROL_NODE_SIZE};
    switch (change) {
    case 39: flip(spend.program, 0); break;
    case 38: flip(control, P2MR_CONTROL_BASE_SIZE); break;
    case 37: control[0] ^= uint8_t(2U << rng.randrange(7)); break; // another leaf version
    case 36: flip(script, 0); break;
    case 35: control.resize(control.size() + 1 + rng.randrange(TAPROOT_CONTROL_NODE_SIZE - 1)); break;
    case 34: if (nodes > 0) control.resize(control.size() - TAPROOT_CONTROL_NODE_SIZE); break;
    case 33:
        if (nodes >= 2) {
            const size_t a{P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * rng.randrange(nodes)};
            const size_t b{P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * rng.randrange(nodes)};
            if (a != b) std::swap_ranges(control.begin() + a, control.begin() + a + TAPROOT_CONTROL_NODE_SIZE, control.begin() + b);
        }
        break;
    case 32: std::ranges::fill(spend.program, 0); if (fdp.ConsumeBool()) spend.program.back() = 0x80; break;
    case 31: spend.program.resize(WITNESS_V2_P2MR_SIZE - 1 + 2 * fdp.ConsumeIntegralInRange<size_t>(0, 1)); break;
    case 30: control.clear(); break;
    default: break;
    }

    // The witness: stack, script, control block and maybe an annex, or only its last elements.
    spend.witness = stack;
    spend.witness.push_back(script);
    spend.witness.push_back(control);
    if (annex_mode == 7) {
        Bytes annex{ANNEX_TAG};
        const Bytes rest{GenElement(fdp, rng, ctx)};
        annex.insert(annex.end(), rest.begin(), rest.end());
        spend.witness.push_back(std::move(annex));
    } else if (annex_mode >= 5) {
        // Make the budget equal to the weight the script is charged, or one less.
        int64_t charged{0};
        Predict(spend, flags, std::numeric_limits<int32_t>::max(), &charged);
        if (charged > 0) {
            if (auto annex{AnnexForBudget(spend.witness, charged - (annex_mode == 5))}) spend.witness.push_back(std::move(*annex));
        }
    }
    if (truncate) {
        const size_t keep{std::min<size_t>(spend.witness.size(), fdp.ConsumeIntegralInRange<size_t>(0, 2))};
        spend.witness.erase(spend.witness.begin(), spend.witness.begin() + (spend.witness.size() - keep));
    }
    return spend;
}

} // namespace

FUZZ_TARGET(p2mr_script_path)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    script_verify_flags flags{script_verify_flags::from_int(fdp.ConsumeIntegral<uint64_t>() & MAX_SCRIPT_VERIFY_FLAGS)};
    flags |= SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    if (fdp.ConsumeIntegralInRange(0, 7) != 7) flags |= SCRIPT_VERIFY_P2MR;
    const Spend spend{GenSpend(fdp, flags)};

    // The transaction that spends the output, with one output or none.
    const CScript program_script{CScript{} << OP_2 << spend.program};
    CScript script_pubkey{program_script};
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    mtx.vin[0].scriptWitness.stack = spend.witness;
    if (spend.p2sh) {
        mtx.vin[0].scriptSig = CScript{} << ToByteVector(program_script);
        script_pubkey = CScript{} << OP_HASH160 << ToByteVector(Hash160(program_script)) << OP_EQUAL;
    }
    const CAmount amount{100'000};
    if (!spend.no_output) mtx.vout.emplace_back(amount - 1'000, CScript{} << OP_TRUE);
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut{amount, script_pubkey}});
    const OracleChecker checker{spend.oracle, &tx, amount, txdata};

    ScriptError error;
    const bool ok{VerifyScript(tx.vin[0].scriptSig, script_pubkey, &tx.vin[0].scriptWitness, flags, checker, &error)};
    assert(ok == (error == SCRIPT_ERR_OK));
    if (const auto expected{Predict(spend, flags)}) {
        assert(ok == expected->ok);
        assert(error == expected->error);
    }
}
