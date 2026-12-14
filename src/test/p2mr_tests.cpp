// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <core_io.h>
#include <crypto/p521.h>
#include <crypto/sha512.h>
#include <crypto/shrincs.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/p2mr.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/sigcache.h>
#include <script/solver.h>
#include <streams.h>
#include <test/data/p2mr_hybrid_secp256k1_vectors.json.h>
#include <test/data/p2mr_script_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <optional>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

namespace {
/** The script error of a spend under some flags, or nothing if it is valid. */
std::optional<std::string> ScriptResult(const CTransaction& tx, const CTxOut& prevout, script_verify_flags flags)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout});
    ScriptError serror;
    const bool ok{VerifyScript(tx.vin[0].scriptSig, prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, TransactionSignatureChecker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL}, &serror)};
    BOOST_CHECK_EQUAL(ok, serror == SCRIPT_ERR_OK);
    if (ok) return std::nullopt;
    return ScriptErrorString(serror);
}

std::optional<std::string> OptionalString(const UniValue& value)
{
    if (value.isNull()) return std::nullopt;
    return value.get_str();
}

const script_verify_flags CONSENSUS_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_TAPROOT};
} // namespace

// The vectors are the spends of test/functional/feature_p2mr.py, which were checked
// against a node there: run it with TEST_DUMP_DIR set to make them again.
BOOST_AUTO_TEST_CASE(script_vectors)
{
    const UniValue vectors{read_json(json_tests::p2mr_script_vectors)};
    size_t valid{0}, ecc{0};
    for (const UniValue& vec : vectors.getValues()) {
        const std::string comment{vec["comment"].get_str()};
        CMutableTransaction mtx;
        BOOST_REQUIRE_MESSAGE(DecodeHexTx(mtx, vec["tx"].get_str()), comment);
        const CTransaction tx{mtx};
        CTxOut prevout;
        SpanReader{ParseHex(vec["prevout"].get_str())} >> prevout;
        const auto error{OptionalString(vec["error"])};
        const auto standard_error{OptionalString(vec["standard_error"])};
        const bool is_ecc{vec["ecc"].get_bool()};
        valid += !error;
        ecc += is_ecc;

        // Where P2MR is not active, anyone can spend the output, in a block only.
        BOOST_CHECK_MESSAGE(!ScriptResult(tx, prevout, CONSENSUS_FLAGS), comment);
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, STANDARD_SCRIPT_VERIFY_FLAGS) == ScriptErrorString(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), comment);
        // P2MR as a consensus rule, and with the standardness rules.
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR) == error, comment);
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR) == standard_error, comment);
        // Once the Tripwire is tripped, every spend through the ECC leaf version fails, and nothing else changes.
        const auto disabled{ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2MR_ECC_DISABLED)};
        if (is_ecc) {
            BOOST_CHECK_MESSAGE(disabled == ScriptErrorString(SCRIPT_ERR_P2MR_ECC_DISABLED), comment);
            BOOST_CHECK_MESSAGE(MaySpendP2MREccLeaf(tx), comment);
        } else {
            BOOST_CHECK_MESSAGE(disabled == error, comment);
        }
        // The flag does nothing without the P2MR rules.
        BOOST_CHECK_MESSAGE(!ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR_ECC_DISABLED), comment);

        // The outputs are P2MR outputs, with a bech32m address of witness version 2.
        std::vector<std::vector<unsigned char>> solutions;
        BOOST_CHECK(Solver(prevout.scriptPubKey, solutions) == TxoutType::WITNESS_V2_P2MR);
        CTxDestination dest;
        BOOST_CHECK(ExtractDestination(prevout.scriptPubKey, dest));
        BOOST_CHECK(GetScriptForDestination(dest) == prevout.scriptPubKey);
    }
    BOOST_CHECK_GE(vectors.size(), 80U);
    BOOST_CHECK_GE(valid, 25U);
    BOOST_CHECK_GE(ecc, 20U);
}

// The vectors for other implementations of the key types with a secp256k1 part. They come
// from contrib/p2mr/gen_hybrid_secp256k1_vectors.py: run it to make them again.
BOOST_AUTO_TEST_CASE(hybrid_secp256k1_vectors)
{
    UniValue file;
    BOOST_REQUIRE(file.read(json_tests::p2mr_hybrid_secp256k1_vectors) && file.isObject());
    const UniValue& keys{file["keys"]};
    const auto secp256k1_pubkey{ParseHex(keys["secp256k1_pubkey"].get_str())};
    const auto p521_pubkey{ParseHex(keys["p521_pubkey"].get_str())};
    const auto shrincs_pubkey{ParseHex(keys["shrincs_pubkey"].get_str())};
    // Public keys go strongest first.
    std::vector<unsigned char> pqc_key{P2MR_PQC_KEY_HYBRID_SECP256K1};
    pqc_key.insert(pqc_key.end(), shrincs_pubkey.begin(), shrincs_pubkey.end());
    pqc_key.insert(pqc_key.end(), p521_pubkey.begin(), p521_pubkey.end());
    pqc_key.insert(pqc_key.end(), secp256k1_pubkey.begin(), secp256k1_pubkey.end());
    BOOST_CHECK_EQUAL(pqc_key.size(), P2MR_PQC_KEY_HYBRID_SECP256K1_SIZE);
    BOOST_CHECK_EQUAL(HexStr(pqc_key), keys["pqc_pubkey_0x07"].get_str());
    std::vector<unsigned char> ecc_key{p521_pubkey};
    ecc_key.insert(ecc_key.end(), secp256k1_pubkey.begin(), secp256k1_pubkey.end());
    BOOST_CHECK_EQUAL(ecc_key.size(), P2MR_ECC_KEY_HYBRID_SECP256K1_SIZE);
    BOOST_CHECK_EQUAL(HexStr(ecc_key), keys["ecc_pubkey_98"].get_str());

    SignatureCache signature_cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    size_t valid{0};
    for (const UniValue& vec : file["vectors"].getValues()) {
        const std::string comment{vec["comment"].get_str()};
        CMutableTransaction mtx;
        BOOST_REQUIRE_MESSAGE(DecodeHexTx(mtx, vec["tx"].get_str()), comment);
        const CTransaction tx{mtx};
        CTxOut prevout;
        SpanReader{ParseHex(vec["prevouts"][0].get_str())} >> prevout;
        const auto error{OptionalString(vec["error"])};
        valid += !error;

        // The spend: as a consensus rule, as a standardness rule, and once the Tripwire is tripped.
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR) == error, comment);
        BOOST_CHECK_MESSAGE(ScriptResult(tx, prevout, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR) == error, comment);
        const bool is_ecc{vec["leaf_version"].getInt<int>() == P2MR_LEAF_ECC};
        const auto disabled{ScriptResult(tx, prevout, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2MR_ECC_DISABLED)};
        BOOST_CHECK_MESSAGE(disabled == (is_ecc ? ScriptErrorString(SCRIPT_ERR_P2MR_ECC_DISABLED) : error), comment);
        // With the signature cache: a second check gets its results from the cache.
        for (int i = 0; i < 2; ++i) {
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::vector<CTxOut>{prevout});
            ScriptError serror;
            const bool ok{VerifyScript(tx.vin[0].scriptSig, prevout.scriptPubKey, &tx.vin[0].scriptWitness, CONSENSUS_FLAGS | SCRIPT_VERIFY_P2MR, CachingTransactionSignatureChecker{&tx, 0, prevout.nValue, /*storeIn=*/true, signature_cache, txdata}, &serror)};
            BOOST_CHECK_MESSAGE(ok == !error, comment);
        }

        // The parts of the witness.
        const auto& stack{tx.vin[0].scriptWitness.stack};
        BOOST_REQUIRE_EQUAL(stack.size(), 3U);
        const auto pubkey{ParseHex(vec["pubkey"].get_str())};
        BOOST_CHECK(pubkey == (is_ecc ? ecc_key : pqc_key));
        const CScript leaf_script{CScript{} << pubkey << OP_CHECKSIG};
        BOOST_CHECK_EQUAL(HexStr(leaf_script), vec["leaf_script"].get_str());
        BOOST_CHECK(std::ranges::equal(stack[1], leaf_script));
        BOOST_CHECK_EQUAL(HexStr(stack[2]), vec["control_block"].get_str());
        const uint256 leaf_hash{ComputeTapleafHash(is_ecc ? P2MR_LEAF_ECC : P2MR_LEAF_PQC, leaf_script)};
        BOOST_CHECK_EQUAL(HexStr(leaf_hash), vec["leaf_hash"].get_str());
        BOOST_CHECK_EQUAL(HexStr(ComputeP2MRMerkleRoot(stack[2], leaf_hash)), vec["merkle_root"].get_str());
        BOOST_CHECK_EQUAL(HexStr(prevout.scriptPubKey), vec["script_pubkey"].get_str());

        // The signature message, with the key_version of the key type.
        const uint8_t hash_type{static_cast<uint8_t>(vec["hash_type"].getInt<int>())};
        const uint8_t key_version{static_cast<uint8_t>(vec["key_version"].getInt<int>())};
        BOOST_CHECK_EQUAL(key_version, is_ecc ? P2MR_ECC_KEY_VERSION_HYBRID_SECP256K1 : P2MR_PQC_KEY_HYBRID_SECP256K1);
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = leaf_hash;
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{prevout});
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, hash_type, is_ecc ? SigVersion::P2MR_ECC : SigVersion::P2MR_PQC, txdata, MissingDataBehavior::ASSERT_FAIL, key_version));
        BOOST_CHECK_EQUAL(HexStr(sighash), vec["sighash"].get_str());

        // The signature is the parts, weakest first, then the hash type unless it is SIGHASH_DEFAULT.
        const auto secp256k1_msg{ParseHex(vec["secp256k1_msg"].get_str())};
        const auto secp256k1_sig{ParseHex(vec["secp256k1_sig"].get_str())};
        const auto p521_msg{ParseHex(vec["p521_msg"].get_str())};
        const auto p521_sig{ParseHex(vec["p521_sig"].get_str())};
        const auto shrincs_msg{is_ecc ? std::vector<unsigned char>{} : ParseHex(vec["shrincs_msg"].get_str())};
        const auto shrincs_sig{is_ecc ? std::vector<unsigned char>{} : ParseHex(vec["shrincs_sig"].get_str())};
        std::vector<unsigned char> sig{secp256k1_sig};
        sig.insert(sig.end(), p521_sig.begin(), p521_sig.end());
        sig.insert(sig.end(), shrincs_sig.begin(), shrincs_sig.end());
        if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
        BOOST_CHECK(stack[0] == sig);
        BOOST_CHECK_EQUAL(HexStr(sig), vec["signature"].get_str());
        // Each part is a valid signature of its message.
        BOOST_CHECK(XOnlyPubKey{secp256k1_pubkey}.VerifySchnorr(uint256{secp256k1_msg}, secp256k1_sig));
        BOOST_CHECK(p521::VerifySchnorr(p521_msg, p521_sig, p521_pubkey));
        if (!is_ecc) BOOST_CHECK(shrincs::Verify(shrincs_msg, shrincs_sig, {}, shrincs_pubkey));
        // In the valid vectors, the messages follow the chained rule.
        if (!error) {
            std::vector<unsigned char> msg{sighash.begin(), sighash.end()};
            BOOST_CHECK(secp256k1_msg == msg);
            msg.insert(msg.end(), secp256k1_sig.begin(), secp256k1_sig.end());
            BOOST_CHECK(p521_msg == msg);
            msg.insert(msg.end(), p521_sig.begin(), p521_sig.end());
            if (!is_ecc) BOOST_CHECK(shrincs_msg == msg);
        }
    }
    BOOST_CHECK_GE(valid, 4U);
}

BOOST_AUTO_TEST_CASE(p521_signature_cache_entry)
{
    // A P-521 signature in a hybrid signature signs more than the signature message, so
    // the cache entry commits to the message and its size.
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    const std::vector<unsigned char> sig(p521::SIGNATURE_SIZE, 1), pubkey(p521::PUBKEY_SIZE, 2);
    std::vector<unsigned char> msg(32, 3);
    uint256 entry32, entry96, entry96_other;
    cache.ComputeEntryP521(entry32, msg, sig, pubkey);
    msg.resize(96, 4);
    cache.ComputeEntryP521(entry96, msg, sig, pubkey);
    msg.back() = 5;
    cache.ComputeEntryP521(entry96_other, msg, sig, pubkey);
    BOOST_CHECK(entry32 != entry96);
    BOOST_CHECK(entry96 != entry96_other);
}

BOOST_AUTO_TEST_CASE(address)
{
    // The example address of BIP 360.
    SelectParams(ChainType::MAIN);
    const std::string address{"bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve"};
    const CTxDestination dest{DecodeDestination(address)};
    BOOST_REQUIRE(IsValidDestination(dest));
    const CScript script{GetScriptForDestination(dest)};
    BOOST_CHECK_EQUAL(script.size(), 34U);
    BOOST_CHECK_EQUAL(script[0], OP_2);
    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK(Solver(script, solutions) == TxoutType::WITNESS_V2_P2MR);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V2_P2MR), "witness_v2_p2mr");
    CTxDestination extracted;
    BOOST_CHECK(ExtractDestination(script, extracted));
    BOOST_CHECK_EQUAL(EncodeDestination(extracted), address);
    // Other sizes of witness v2 programs are not P2MR.
    BOOST_CHECK(Solver(CScript{} << OP_2 << std::vector<unsigned char>(20), solutions) == TxoutType::WITNESS_UNKNOWN);
    SelectParams(ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(tripwire)
{
    // The key is the first of SHA512("P2MR/Tripwire/P-521" || i) that is on the curve.
    std::optional<std::vector<unsigned char>> nums;
    for (unsigned char i = 0; !nums; ++i) {
        const std::string tag{"P2MR/Tripwire/P-521"};
        std::vector<unsigned char> candidate(p521::PUBKEY_SIZE, 0);
        CSHA512().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Write(&i, 1).Finalize(candidate.data() + 2);
        if (p521::IsValidPubKey(candidate)) nums = candidate;
    }
    BOOST_CHECK(std::ranges::equal(*nums, P2MR_TRIPWIRE_NUMS_KEY));

    // It is the Tripwire of every network, unless the test option replaces it.
    const CScript script{GetP2MRTripwireScript(P2MR_TRIPWIRE_NUMS_KEY)};
    BOOST_CHECK_EQUAL(script.size(), 34U);
    BOOST_CHECK_EQUAL(script[0], OP_2);
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        BOOST_CHECK(std::ranges::equal(params->GetConsensus().p2mr_tripwire_script, script));
        // P2MR is not active on any network by default.
        BOOST_CHECK_EQUAL(params->GetConsensus().P2MRHeight, std::numeric_limits<int>::max());
    }
    // The script is a tree of two leaves "<key> OP_CHECKSIG" of the ECC leaf version.
    const CScript leaf{CScript{} << std::vector<unsigned char>{P2MR_TRIPWIRE_NUMS_KEY.begin(), P2MR_TRIPWIRE_NUMS_KEY.end()} << OP_CHECKSIG};
    const uint256 leaf_hash{ComputeTapleafHash(P2MR_LEAF_ECC, leaf)};
    std::vector<unsigned char> control{P2MR_LEAF_ECC | 1};
    control.insert(control.end(), leaf_hash.begin(), leaf_hash.end());
    BOOST_CHECK(std::ranges::equal(ComputeP2MRMerkleRoot(control, leaf_hash), std::span{script}.subspan(2)));

    // The marker of a tripped Tripwire is an outpoint of no transaction.
    BOOST_CHECK_EQUAL(GetP2MRTripwireMarker().n, 0U);
    BOOST_CHECK(!GetP2MRTripwireMarker().hash.IsNull());
}

BOOST_AUTO_TEST_CASE(may_spend_ecc_leaf)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    auto& stack{mtx.vin[0].scriptWitness.stack};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{}, {P2MR_LEAF_ECC | 1}};
    BOOST_CHECK(MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{}, std::vector<unsigned char>(65, P2MR_LEAF_ECC)};
    BOOST_CHECK(MaySpendP2MREccLeaf(CTransaction{mtx}));
    // With an annex.
    stack.push_back({ANNEX_TAG});
    BOOST_CHECK(MaySpendP2MREccLeaf(CTransaction{mtx}));
    // Another leaf version, a control block of another size, and a single element.
    stack = {{}, {P2MR_LEAF_PQC | 1}};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{}, std::vector<unsigned char>(64, P2MR_LEAF_ECC)};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
    stack = {{P2MR_LEAF_ECC | 1}};
    BOOST_CHECK(!MaySpendP2MREccLeaf(CTransaction{mtx}));
}

/** DUMMY_CHECKER accepts every non-empty signature, of the leaf versions of P2MR too. */
BOOST_AUTO_TEST_CASE(dummy_checker_p2mr)
{
    const std::vector<unsigned char> sig(64, 0x01);
    const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
    for (const SigVersion sigversion : {SigVersion::P2MR_PQC, SigVersion::P2MR_ECC}) {
        // A known public key of the leaf version: a SHRINCS key, or a P-521 key.
        std::vector<unsigned char> pubkey(sigversion == SigVersion::P2MR_PQC ? P2MR_PQC_KEY_SHRINCS_SIZE : P2MR_ECC_KEY_SIZE, 0x02);
        if (sigversion == SigVersion::P2MR_PQC) pubkey[0] = P2MR_PQC_KEY_SHRINCS;

        ScriptExecutionData execdata;
        ScriptError err{SCRIPT_ERR_OK};
        BOOST_CHECK(DUMMY_CHECKER.CheckP2MRSignature(sig, pubkey, sigversion, execdata, &err));
        BOOST_CHECK(!DUMMY_CHECKER.CheckP2MRSignature({}, pubkey, sigversion, execdata, &err));

        // The script <pubkey> OP_CHECKSIG with the signature on the stack passes.
        std::vector<std::vector<unsigned char>> stack{sig};
        execdata.m_validation_weight_left = 1000;
        execdata.m_validation_weight_left_init = true;
        err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK(EvalScript(stack, CScript{} << pubkey << OP_CHECKSIG, flags, DUMMY_CHECKER, sigversion, execdata, &err));
        BOOST_CHECK_EQUAL(ScriptErrorString(err), ScriptErrorString(SCRIPT_ERR_OK));
        BOOST_REQUIRE_EQUAL(stack.size(), 1U);
        BOOST_CHECK(!stack.back().empty() && stack.back()[0] == 1);
    }
}

/** The signature message of a PQC leaf has an explicit hash type: SIGHASH_DEFAULT is not valid. */
BOOST_AUTO_TEST_CASE(sighash_pqc_hash_type)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].scriptWitness.stack = {{0x01}};
    mtx.vout.emplace_back(0, CScript{} << OP_TRUE);
    const CTransaction tx{mtx};
    CTxOut prevout{1000, CScript{} << OP_2 << std::vector<unsigned char>(32, 0x01)};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout});
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = uint256::ONE;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    uint256 sighash;
    for (const uint8_t key_version : {P2MR_PQC_KEY_SHRINCS, P2MR_PQC_KEY_HYBRID, P2MR_PQC_KEY_HYBRID_SECP256K1}) {
        BOOST_CHECK(!SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::P2MR_PQC, txdata, MissingDataBehavior::ASSERT_FAIL, key_version));
        for (const uint8_t hash_type : {uint8_t{SIGHASH_ALL}, uint8_t{SIGHASH_NONE}, uint8_t{SIGHASH_SINGLE}, uint8_t{SIGHASH_ALL | SIGHASH_ANYONECANPAY}}) {
            BOOST_CHECK(SignatureHashSchnorr(sighash, execdata, tx, 0, hash_type, SigVersion::P2MR_PQC, txdata, MissingDataBehavior::ASSERT_FAIL, key_version));
        }
    }
    // The ECC leaf version keeps SIGHASH_DEFAULT.
    BOOST_CHECK(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::P2MR_ECC, txdata, MissingDataBehavior::ASSERT_FAIL));
}

/** Every script verification flag is accounted for in policy: it is a standard flag, one of the
 *  P2MR consensus flags that the mempool takes from the block flags, or one of HashCover's, which
 *  it adds once the deployment is active for the next block. A consensus flag in none of the three
 *  would be enforced in blocks and skipped in the mempool. */
BOOST_AUTO_TEST_CASE(policy_flag_mask_is_complete)
{
    for (uint8_t bit{0}; bit < static_cast<uint8_t>(SCRIPT_VERIFY_END_MARKER); ++bit) {
        const script_verify_flags flag{static_cast<script_verify_flag_name>(bit)};
        // SIGPUSHONLY is no rule of blocks or of the mempool.
        if (flag == SCRIPT_VERIFY_SIGPUSHONLY) continue;
        const int groups{int{!!(flag & STANDARD_SCRIPT_VERIFY_FLAGS)} + int{!!(flag & P2MR_SCRIPT_VERIFY_FLAGS)} + int{!!(flag & HASHCOVER_SCRIPT_VERIFY_FLAGS)}};
        BOOST_CHECK_MESSAGE(groups == 1, "script verification flag " << int{bit} << " is in " << groups << " of the standard, P2MR and HashCover flags: add it to one in policy/policy.h");
    }
    // The flags that the P2MR deployment and the Tripwire add to blocks.
    BOOST_CHECK(P2MR_SCRIPT_VERIFY_FLAGS == (SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2MR_ECC_DISABLED));
}

BOOST_AUTO_TEST_SUITE_END()
