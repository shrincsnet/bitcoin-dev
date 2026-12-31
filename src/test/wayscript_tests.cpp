// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/wayscript.h>

#include <crypto/p521/schnorr_equation.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <test/data/waystone_p521_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

// Waystone outputs (in witness v3) and Wayscript, as far as they need no real signature, and the
// vectors of BIP-Schnorr-secp521r1. feature_waystone.py has the spends with real signatures.

using valtype = std::vector<unsigned char>;

namespace {

constexpr script_verify_flags BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
constexpr script_verify_flags HASHSTONE_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_C2};
constexpr script_verify_flags FLAGS{HASHSTONE_FLAGS | SCRIPT_VERIFY_WAYSTONE};
const valtype LARGE(MAX_SCRIPT_ELEMENT_SIZE + 1, 0x01);

/** Takes any signature, and counts the checks. */
class CountingChecker : public BaseSignatureChecker
{
public:
    mutable int checks{0};
    bool CheckWayscriptSignature(std::span<const unsigned char>, std::span<const unsigned char>, ScriptExecutionData&, ScriptError*) const override
    {
        ++checks;
        return true;
    }
    bool CheckLockTime(const CScriptNum&) const override { return true; }
    bool CheckSequence(const CScriptNum&) const override { return true; }
};

ScriptError Verify(const CScript& script_pubkey, const std::vector<valtype>& stack, script_verify_flags flags, const BaseSignatureChecker& checker = CountingChecker(), const CScript& script_sig = {})
{
    const CScriptWitness witness{stack};
    ScriptError err;
    const bool ret{VerifyScript(script_sig, script_pubkey, &witness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ret, err == SCRIPT_ERR_OK);
    return err;
}

/** The output whose only leaf is script. */
CScript Output(const CScript& script, uint8_t leaf_version = WAYSTONE_LEAF_WAYSCRIPT, opcodetype witness_version = OP_3)
{
    return CScript() << witness_version << ToByteVector(ComputeTapleafHash(leaf_version, script));
}

ScriptError Spend(std::vector<valtype> stack, const CScript& script, script_verify_flags flags = FLAGS, uint8_t leaf_version = WAYSTONE_LEAF_WAYSCRIPT, const BaseSignatureChecker& checker = CountingChecker())
{
    stack.emplace_back(script.begin(), script.end());
    stack.push_back({leaf_version});
    return Verify(Output(script, leaf_version), stack, flags, checker);
}

ScriptError Run(const CScript& script, std::vector<valtype> stack, int64_t budget, const BaseSignatureChecker& checker, script_verify_flags flags = FLAGS)
{
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left = budget;
    execdata.m_validation_weight_left_init = true;
    ScriptError err;
    const bool ret{EvalScript(stack, script, flags, checker, SigVersion::WAYSCRIPT, execdata, &err)};
    BOOST_CHECK_EQUAL(ret, err == SCRIPT_ERR_OK);
    return err;
}

valtype Key(uint8_t key_type)
{
    valtype key(1 + wayscript::KeyDataSize(key_type), 0x02);
    key[0] = key_type;
    return key;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(wayscript_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(secp521r1_vectors)
{
    const UniValue vectors{read_json(json_tests::waystone_p521_vectors)};
    size_t valid{0};
    for (const UniValue& v : vectors[0].getValues()) {
        const auto pubkey{ParseHex(v["pubkey"].get_str())}, msg{ParseHex(v["msg"].get_str())}, sig{ParseHex(v["sig"].get_str())};
        BOOST_CHECK_MESSAGE(wayscript::VerifySecp521r1(sig, pubkey, msg) == v["valid"].get_bool(), v["comment"].get_str());
        if (!v["valid"].get_bool()) continue;
        // For a few of them, every bit of the header bytes and a bit of every other byte matters.
        if (++valid > 4) continue;
        for (size_t pos{0}; pos < sig.size(); ++pos) {
            for (int bit{pos ? static_cast<int>(pos % 8) : 0}; bit < 8; ++bit) {
                auto bad{sig};
                bad[pos] ^= 1 << bit;
                BOOST_CHECK(!wayscript::VerifySecp521r1(bad, pubkey, msg));
                if (pos) break;
            }
        }
        for (int bit{0}; bit < 8; ++bit) {
            auto bad{pubkey};
            bad[0] ^= 1 << bit;
            BOOST_CHECK(!wayscript::VerifySecp521r1(sig, bad, msg));
        }
        BOOST_CHECK(!wayscript::VerifySecp521r1(std::span{sig}.first(130), pubkey, msg));
        BOOST_CHECK(!wayscript::VerifySecp521r1(sig, std::span{pubkey}.first(65), msg));
    }
    BOOST_CHECK_EQUAL(vectors[0].size(), 91U);
    BOOST_CHECK_EQUAL(valid, 67U);

    // 0*G == P + (n-1)*P holds for every point, so the equation tells which encodings are points.
    const auto n_minus_1{ParseHex("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408")};
    auto n{n_minus_1};
    n.back() += 1;
    const valtype zero(66, 0);
    BOOST_CHECK_EQUAL(vectors[1].size(), 13U);
    for (const UniValue& v : vectors[1].getValues()) {
        auto point{ParseHex(v["point"].get_str())};
        const uint8_t header{point[0]};
        if ((header & 0xfc) != 0x08) {
            BOOST_CHECK(!v["valid"].get_bool()); // Covered by the changes to header bytes above.
            continue;
        }
        point[0] = (header & 2 ? 0x80 : 0) | (header & 1);
        BOOST_CHECK_MESSAGE(bitcoin_p521_schnorr_equation(point.data(), point.data(), n_minus_1.data(), zero.data()) == v["valid"].get_bool(), v["comment"].get_str());
        BOOST_CHECK(!bitcoin_p521_schnorr_equation(point.data(), point.data(), zero.data(), n.data()));
    }
}

BOOST_AUTO_TEST_CASE(key_types)
{
    using namespace wayscript;
    int defined{0};
    for (int t{0}; t < 256; ++t) defined += IsDefinedKeyType(t);
    BOOST_CHECK_EQUAL(defined, 7);
    for (const uint8_t t : {0x00, 0x04, 0x05, 0x80, 0x81, 0xc3, 0x20}) {
        BOOST_CHECK(!IsDefinedKeyType(t));
        BOOST_CHECK_EQUAL(SignatureCost(t, 6000), 0);
    }
    struct Case { uint8_t type; size_t key, fixed; int64_t fixed_cost; };
    for (const auto& c : {Case{0x01, 32, 64, 50}, {0x02, 66, 131, 131}, {0x03, 98, 195, 181}, {0x40, 48, 0, 0}, {0x41, 80, 64, 50}, {0x42, 114, 131, 131}, {0x43, 146, 195, 181}}) {
        BOOST_CHECK(IsDefinedKeyType(c.type));
        BOOST_CHECK_EQUAL(KeyDataSize(c.type), c.key);
        BOOST_CHECK_EQUAL(FixedSignatureSize(c.type), c.fixed);
        for (const size_t shrincs_size : {size_t{0}, size_t{548}, size_t{5777}}) {
            const int64_t cost{c.fixed_cost + (c.type & KEY_SHRINCS ? static_cast<int64_t>(shrincs_size) : 0)};
            BOOST_CHECK_EQUAL(SignatureCost(c.type, c.fixed + shrincs_size + 1), cost);
            valtype sig(c.fixed + shrincs_size, 0);
            if (shrincs_size) sig[c.fixed] = shrincs_size == 5777 ? 255 : 254;
            BOOST_CHECK_EQUAL(IsValidSignatureSize(c.type, sig), (c.type & KEY_SHRINCS) ? shrincs_size != 0 : shrincs_size == 0);
            sig.push_back(0);
            BOOST_CHECK(!IsValidSignatureSize(c.type, sig));
        }
        // Shorter than its fixed part.
        BOOST_CHECK(!IsValidSignatureSize(c.type, valtype(c.fixed ? c.fixed - 1 : 0)));
        BOOST_CHECK(!IsValidSignatureSize(c.type, {}));
    }
    BOOST_CHECK_EQUAL(MAX_SIGNATURE_SIZE, 5973U);
}

// The flag, the output type and the leaf version decide which rules apply, and Hashstone's outputs keep theirs.
BOOST_AUTO_TEST_CASE(rule_selection)
{
    const CScript fails{CScript() << OP_0}, succeeds{CScript() << OP_1};
    BOOST_CHECK_EQUAL(Spend({}, succeeds), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Spend({}, fails), SCRIPT_ERR_EVAL_FALSE);
    // Without the flag it is an unknown witness program, whatever hashstone's flags.
    BOOST_CHECK_EQUAL(Spend({}, fails, HASHSTONE_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Spend({}, succeeds, HASHSTONE_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    // And it does not depend on them.
    BOOST_CHECK_EQUAL(Spend({}, fails, BASE_FLAGS | SCRIPT_VERIFY_WAYSTONE), SCRIPT_ERR_EVAL_FALSE);

    // Every other leaf version is undefined: 0xc0, and odd ones, which are not a leaf version and a parity bit.
    for (const uint8_t version : {0x00, 0x51, 0xc0, 0xc1, 0xc3, 0xff}) {
        BOOST_CHECK_EQUAL(Spend({}, fails, FLAGS, version), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Spend({}, fails, FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION, version), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
    }
    const valtype script(fails.begin(), fails.end());
    BOOST_CHECK_EQUAL(Verify(Output(fails), {script, {0xc3}}, FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

    // The same tree in witness v2 is Hashstone's, which wants 0xc3, and gives a key of 33 bytes no meaning.
    BOOST_CHECK_EQUAL(Verify(Output(fails, 0xc2, OP_2), {script, {0xc2}}, FLAGS), SCRIPT_ERR_P2MR_CONTROL_BIT);
    BOOST_CHECK_EQUAL(Verify(Output(fails, 0xc2, OP_2), {script, {0xc3}}, FLAGS), SCRIPT_ERR_EVAL_FALSE);
    const CScript checksig{CScript() << Key(0x01) << OP_CHECKSIG};
    const valtype checksig_bytes(checksig.begin(), checksig.end());
    const BaseSignatureChecker refusing;
    BOOST_CHECK_EQUAL(Verify(Output(checksig, 0xc2, OP_2), {{0x01}, checksig_bytes, {0xc3}}, FLAGS, refusing), SCRIPT_ERR_OK);
    BOOST_CHECK_NE(Verify(Output(checksig), {valtype(65, 0x01), checksig_bytes, {0xc2}}, FLAGS, refusing), SCRIPT_ERR_OK);

    // Not in P2SH, and only with a program of 32 bytes.
    const CScript redeem{Output(fails)};
    const CScript p2sh{CScript() << OP_HASH160 << ToByteVector(CScriptID(redeem)) << OP_EQUAL};
    BOOST_CHECK_EQUAL(Verify(p2sh, {script, {0xc2}}, FLAGS, refusing, CScript() << valtype(redeem.begin(), redeem.end())), SCRIPT_ERR_OK);
    for (const size_t size : {31, 33}) BOOST_CHECK_EQUAL(Verify(CScript() << OP_3 << valtype(size, 0x01), {script, {0xc2}}, FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(witness_structure)
{
    const CScript script{CScript() << OP_1};
    const valtype script_bytes(script.begin(), script.end()), control{0xc2}, annex{ANNEX_TAG};
    const CScript output{Output(script)};
    BOOST_CHECK_EQUAL(Verify(output, {}, FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY);
    BOOST_CHECK_EQUAL(Verify(output, {control}, FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(Verify(output, {annex}, FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(Verify(output, {control, annex}, FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(Verify(output, {script_bytes, control}, FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Verify(output, {script_bytes, control, annex}, FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Verify(output, {script_bytes, control, annex, annex}, FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(Verify(output, {script_bytes, {}}, FLAGS), SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    for (const size_t size : {2, 32, 34, 1 + 32 * 129}) {
        valtype wrong(size, 0x01);
        wrong[0] = 0xc2;
        BOOST_CHECK_EQUAL(Verify(output, {script_bytes, wrong}, FLAGS), SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    }
    // The deepest leaf.
    valtype deep(1 + 32 * 128, 0x07);
    deep[0] = 0xc2;
    const uint256 root{ComputeP2MRMerkleRoot(deep, ComputeTapleafHash(0xc2, script))};
    BOOST_CHECK_EQUAL(Verify(CScript() << OP_3 << ToByteVector(root), {script_bytes, deep}, FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(signature_opcodes)
{
    constexpr auto DISCOURAGE{FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE};
    for (int t{0}; t < 256; ++t) {
        const uint8_t type(t);
        const bool defined{wayscript::IsDefinedKeyType(type)};
        const valtype key{Key(type)}, sig(wayscript::FixedSignatureSize(type) + 11, 0x01);
        const int64_t cost{wayscript::SignatureCost(type, sig.size())};
        const CScript script{CScript() << sig << key << OP_CHECKSIGVERIFY << sig << key << OP_CHECKSIGVERIFY << sig << OP_1 << key << OP_CHECKSIGADD << OP_2 << OP_EQUAL};
        CountingChecker exact, short_by_one;
        BOOST_CHECK_EQUAL(Run(script, {}, 3 * cost, exact), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(exact.checks, defined ? 3 : 0);
        if (defined) {
            BOOST_CHECK_EQUAL(Run(script, {}, 3 * cost - 1, short_by_one), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
            BOOST_CHECK_EQUAL(short_by_one.checks, 2);
        }
        BOOST_CHECK_EQUAL(Run(script, {}, 3 * cost, exact, DISCOURAGE), defined ? SCRIPT_ERR_OK : SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);

        // Key data of a wrong size fails for a defined type, but only with a signature.
        for (const size_t size : {key.size() - 1, key.size() + 1}) {
            if (size == 0) continue;
            valtype wrong(size, 0x02);
            wrong[0] = type;
            CountingChecker none;
            BOOST_CHECK_EQUAL(Run(CScript() << sig << wrong << OP_CHECKSIG, {}, 10000, none), defined ? SCRIPT_ERR_WAYSCRIPT_PUBKEY_SIZE : SCRIPT_ERR_OK);
            BOOST_CHECK_EQUAL(Run(CScript() << OP_0 << wrong << OP_CHECKSIG, {}, 0, none), SCRIPT_ERR_OK);
            BOOST_CHECK_EQUAL(none.checks, 0);
        }
        CountingChecker none;
        BOOST_CHECK_EQUAL(Run(CScript() << OP_0 << key << OP_CHECKSIGVERIFY, {}, 0, none), SCRIPT_ERR_CHECKSIGVERIFY);
        BOOST_CHECK_EQUAL(Run(CScript() << OP_0 << OP_5 << key << OP_CHECKSIGADD << OP_5 << OP_EQUALVERIFY, {}, 0, none), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(none.checks, 0);
    }
    for (const auto op : {OP_0, OP_1}) BOOST_CHECK_EQUAL(Run(CScript() << op << OP_0 << OP_CHECKSIG, {}, 100, CountingChecker()), SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);

    // The budget is the size of the witness, without the 50 of BIP 342: 5 checks of a 65-byte signature.
    const valtype key{Key(0x01)}, sig(65, 0x01);
    for (const size_t pad : {0, 1}) {
        // Witness: number of elements, padding, signature, script, control. The script drops the padding.
        CScript script{CScript() << OP_SWAP << OP_DROP << key};
        for (int i{0}; i < 4; ++i) script << OP_2DUP << OP_CHECKSIGVERIFY;
        script << OP_CHECKSIG;
        const size_t rest{1 + 1 + (1 + sig.size()) + (1 + script.size()) + 2};
        BOOST_REQUIRE_LT(rest, 249U);
        const ScriptError err{Spend({valtype(249 - rest + pad, 0x07), sig}, script)};
        BOOST_CHECK_EQUAL(err, pad ? SCRIPT_ERR_OK : SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    }
}

BOOST_AUTO_TEST_CASE(large_elements)
{
    // operands: the operands of an opcode, bottom to top. forbidden: which of them, from the top, may not be large.
    struct Case { std::vector<opcodetype> ops; int operands; std::vector<int> forbidden; valtype small{0x01}; };
    std::vector<Case> cases{
        {{OP_DROP}, 1, {}}, {{OP_2DROP}, 2, {}}, {{OP_NIP}, 2, {}}, {{OP_SWAP}, 2, {}}, {{OP_2SWAP}, 4, {}}, {{OP_ROT}, 3, {}},
        {{OP_2ROT}, 6, {}}, {{OP_TOALTSTACK, OP_FROMALTSTACK}, 1, {}}, {{OP_DEPTH}, 1, {}}, {{OP_SIZE}, 1, {}}, {{OP_NOP}, 1, {}},
        {{OP_TUCK}, 2, {1}}, {{OP_OVER}, 2, {2}}, {{OP_2OVER}, 4, {3, 4}}, {{OP_DUP}, 1, {1}}, {{OP_2DUP}, 2, {1, 2}}, {{OP_3DUP}, 3, {1, 2, 3}},
        {{OP_IFDUP}, 1, {1}}, {{OP_VERIFY}, 1, {1}}, {{OP_IF, OP_ENDIF}, 1, {1}}, {{OP_NOTIF, OP_ENDIF}, 1, {1}},
        {{OP_CHECKLOCKTIMEVERIFY}, 1, {1}}, {{OP_CHECKSEQUENCEVERIFY}, 1, {1}},
        // The top element is 1, so these take the third from the top.
        {{OP_PICK}, 3, {1, 3}}, {{OP_ROLL}, 3, {1}},
        {{OP_WITHIN}, 3, {1, 2, 3}},
    };
    for (const auto op : {OP_EQUAL, OP_EQUALVERIFY, OP_ADD, OP_SUB, OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL, OP_LESSTHAN, OP_GREATERTHAN, OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL, OP_MIN, OP_MAX}) cases.push_back({{op}, 2, {1, 2}});
    for (const auto op : {OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL, OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256}) cases.push_back({{op}, 1, {1}});

    constexpr auto RUN_FLAGS{FLAGS | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY};
    for (const Case& c : cases) {
        CScript script, skipped{CScript() << OP_0 << OP_IF};
        for (const auto op : c.ops) script << op;
        for (const auto op : c.ops) skipped << op;
        skipped << OP_ENDIF;
        BOOST_CHECK_EQUAL(Run(script, std::vector<valtype>(c.operands, c.small), 0, CountingChecker(), RUN_FLAGS), SCRIPT_ERR_OK);
        for (int depth{1}; depth <= c.operands; ++depth) {
            std::vector<valtype> stack(c.operands, c.small);
            stack[c.operands - depth] = LARGE;
            const bool forbidden{std::ranges::find(c.forbidden, depth) != c.forbidden.end()};
            BOOST_CHECK_MESSAGE(Run(script, stack, 0, CountingChecker(), RUN_FLAGS) == (forbidden ? SCRIPT_ERR_WAYSCRIPT_LARGE_ELEMENT : SCRIPT_ERR_OK), GetOpName(c.ops[0]) << " " << depth);
            // 520 bytes is not large, and an opcode that is not executed reads nothing.
            stack[c.operands - depth].pop_back();
            BOOST_CHECK_NE(Run(script, stack, 0, CountingChecker(), RUN_FLAGS), SCRIPT_ERR_WAYSCRIPT_LARGE_ELEMENT);
            stack[c.operands - depth] = LARGE;
            BOOST_CHECK_EQUAL(Run(skipped, stack, 0, CountingChecker(), RUN_FLAGS), SCRIPT_ERR_OK);
        }
    }
    // Signature opcodes take large signatures, and large keys of unknown types, but no large counter.
    const valtype unknown(6000, 0x05);
    BOOST_CHECK_EQUAL(Spend({LARGE, unknown}, CScript() << OP_CHECKSIG), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Spend({LARGE, unknown}, CScript() << OP_0 << OP_SWAP << OP_CHECKSIGADD), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Spend({{0x01}, LARGE, {0x05}}, CScript() << OP_CHECKSIGADD), SCRIPT_ERR_SCRIPTNUM);
    // The final check may read one.
    BOOST_CHECK_EQUAL(Spend({valtype(6000, 0x01)}, CScript() << OP_NOP), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Spend({valtype(6000, 0x00)}, CScript() << OP_NOP), SCRIPT_ERR_EVAL_FALSE);
    // Limits: 6000 bytes in the witness and 520 in a push.
    BOOST_CHECK_EQUAL(Spend({valtype(6001, 0x01)}, CScript() << OP_NOP), SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK_EQUAL(Spend({}, CScript() << valtype(520, 0x01)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Spend({}, CScript() << LARGE), SCRIPT_ERR_PUSH_SIZE);
    // OP_SUCCESSx overrides them.
    BOOST_CHECK_EQUAL(Spend({valtype(6001, 0x01)}, CScript() << OP_RESERVED), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(transaction_checker)
{
    for (const uint8_t type : {0x01, 0x02, 0x03, 0x40, 0x41, 0x42, 0x43}) {
        const CScript script{CScript() << Key(type) << OP_CHECKSIG};
        const CScript output{Output(script)};
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vout.emplace_back(1, CScript() << OP_1);
        const auto spend{[&](const valtype& sig, bool spent_outputs = true) {
            const std::vector<valtype> stack{sig, {script.begin(), script.end()}, {0xc2}};
            tx.vin[0].scriptWitness = CScriptWitness{stack};
            PrecomputedTransactionData txdata;
            txdata.Init(tx, spent_outputs ? std::vector<CTxOut>{CTxOut{2, output}} : std::vector<CTxOut>{});
            BOOST_CHECK_EQUAL(txdata.m_waystone_ready, spent_outputs);
            return Verify(output, stack, FLAGS, MutableTransactionSignatureChecker{&tx, 0, 2, txdata, MissingDataBehavior::FAIL});
        }};
        const size_t fixed{wayscript::FixedSignatureSize(type)};
        valtype body(fixed + (type & 0x40 ? 548 : 0), 0x01);
        if (type & 0x40) body[fixed] = 254;
        const auto with{[&](uint8_t hash_type) { valtype sig{body}; sig.push_back(hash_type); return sig; }};
        for (int hash_type{0}; hash_type < 256; ++hash_type) {
            const bool ok{(hash_type & 0x7f) >= 1 && (hash_type & 0x7f) <= 3};
            BOOST_CHECK_EQUAL(spend(with(hash_type)), ok ? SCRIPT_ERR_WAYSCRIPT_SIG : SCRIPT_ERR_WAYSCRIPT_SIG_HASHTYPE);
        }
        BOOST_CHECK_EQUAL(spend(with(SIGHASH_ALL), /*spent_outputs=*/false), SCRIPT_ERR_WAYSCRIPT_SIG_HASHTYPE);
        BOOST_CHECK_EQUAL(spend(body), SCRIPT_ERR_WAYSCRIPT_SIG_SIZE); // no hash type
        BOOST_CHECK_EQUAL(spend(valtype(body.size() + 2, 0x01)), SCRIPT_ERR_WAYSCRIPT_SIG_SIZE);
        tx.vout.clear();
        BOOST_CHECK_EQUAL(spend(with(SIGHASH_SINGLE)), SCRIPT_ERR_WAYSCRIPT_SIG_HASHTYPE);
        BOOST_CHECK_EQUAL(spend(with(SIGHASH_NONE)), SCRIPT_ERR_WAYSCRIPT_SIG);
    }
}

BOOST_AUTO_TEST_CASE(signature_cache)
{
    // A real secp521r1 signature of a 32-byte message, as one of key type 0x02.
    const UniValue vectors{read_json(json_tests::waystone_p521_vectors)};
    const CTransaction tx{CMutableTransaction{}};
    PrecomputedTransactionData txdata;
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    const CachingTransactionSignatureChecker storing{&tx, 0, 0, /*storeIn=*/true, cache, txdata};
    const auto stored{[&](const uint256& hash, const valtype& sig, const valtype& key) {
        uint256 entry;
        cache.ComputeEntryWayscript(entry, hash, sig, key);
        return cache.Get(entry, /*erase=*/false);
    }};
    size_t checked{0};
    for (const UniValue& v : vectors[0].getValues()) {
        const auto msg{ParseHex(v["msg"].get_str())};
        if (msg.size() != 32 || !v["valid"].get_bool()) continue;
        ++checked;
        const uint256 hash{msg};
        valtype key{ParseHex(v["pubkey"].get_str())};
        key.insert(key.begin(), 0x02);
        const auto sig{ParseHex(v["sig"].get_str())};
        auto bad{sig};
        bad.back() ^= 1;
        BOOST_CHECK(!storing.VerifyWayscriptSignature(bad, key, hash));
        BOOST_CHECK(!stored(hash, bad, key));
        BOOST_CHECK(!stored(hash, sig, key));
        BOOST_CHECK(storing.VerifyWayscriptSignature(sig, key, hash));
        BOOST_CHECK(stored(hash, sig, key));
        BOOST_CHECK(!stored(uint256::ONE, sig, key));
    }
    BOOST_CHECK_GT(checked, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
