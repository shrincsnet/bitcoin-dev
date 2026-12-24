// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <streams.h>
#include <test/data/hashcover_script_assets.json.h>
#include <test/data/p521_tapscript_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <limits>
#include <string>
#include <vector>

using namespace util::hex_literals;

script_verify_flags ParseScriptFlags(std::string strFlags);

namespace {

/** Flags whose presence changes these spends. The others are always as the entry lists them. */
constexpr script_verify_flags VARIED{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                     SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_CHECKSHRINCS | SCRIPT_VERIFY_P2MR_TAPSCRIPT | SCRIPT_VERIFY_P521};

/** The reference implementation's P2MR flag: here P2MR, and its leaves of version 0xc0 as tapscript. */
constexpr script_verify_flags REFERENCE_P2MR{SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2MR_TAPSCRIPT};

/** Parse flags of the reference implementation: its P2MR includes the leaves of version 0xc0. */
script_verify_flags ParseReferenceFlags(const std::string& names)
{
    script_verify_flags flags{ParseScriptFlags(names)};
    if (flags & SCRIPT_VERIFY_P2MR) flags |= SCRIPT_VERIFY_P2MR_TAPSCRIPT;
    return flags;
}

/** Every combination of the VARIED flags that a chain can have. */
std::vector<script_verify_flags> VariedCombinations()
{
    const script_verify_flags bits[]{SCRIPT_VERIFY_P2SH, SCRIPT_VERIFY_WITNESS, SCRIPT_VERIFY_TAPROOT,
                                     SCRIPT_VERIFY_P2MR, SCRIPT_VERIFY_CHECKSHRINCS, SCRIPT_VERIFY_P2MR_TAPSCRIPT, SCRIPT_VERIFY_P521};
    std::vector<script_verify_flags> ret;
    for (unsigned i = 0; i < (1u << std::size(bits)); ++i) {
        script_verify_flags f{SCRIPT_VERIFY_NONE};
        for (size_t b = 0; b < std::size(bits); ++b) {
            if (i & (1u << b)) f |= bits[b];
        }
        if ((f & SCRIPT_VERIFY_WITNESS) && !(f & SCRIPT_VERIFY_P2SH)) continue;
        if ((f & SCRIPT_VERIFY_TAPROOT) && !(f & SCRIPT_VERIFY_WITNESS)) continue;
        if ((f & SCRIPT_VERIFY_P2MR) && !(f & SCRIPT_VERIFY_WITNESS)) continue;
        if ((f & SCRIPT_VERIFY_P2MR_TAPSCRIPT) && !(f & SCRIPT_VERIFY_P2MR)) continue;
        ret.push_back(f);
    }
    return ret;
}

bool Verify(const UniValue& spend, CMutableTransaction mtx, const std::vector<CTxOut>& prevouts, size_t idx,
            script_verify_flags flags, SignatureCache& cache, ScriptError& err)
{
    const auto script_sig{ParseHex(spend["scriptSig"].get_str())};
    mtx.vin[idx].scriptSig = CScript(script_sig.begin(), script_sig.end());
    std::vector<std::vector<unsigned char>> stack;
    for (const UniValue& item : spend["witness"].getValues()) stack.push_back(ParseHex(item.get_str()));
    mtx.vin[idx].scriptWitness.stack = stack;
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>(prevouts));
    CachingTransactionSignatureChecker checker{&tx, static_cast<unsigned>(idx), prevouts[idx].nValue, /*storeIn=*/false, cache, txdata};
    return VerifyScript(tx.vin[idx].scriptSig, prevouts[idx].scriptPubKey, &tx.vin[idx].scriptWitness, flags, checker, &err);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(hashcover_tests, BasicTestingSetup)

/** The entries of the reference vectors whose result differs here, by design: they spend a P2MR
 *  leaf of version 0xc2, which the reference leaves undefined (it succeeds unexecuted) and which
 *  is the PQC leaf version of this branch's P2MR (doc/p2mr-pqc.md). */
bool IsLeafVersion0xc2Entry(const std::string& comment)
{
    return comment.starts_with("p2mr/future: leaf version 0xc2");
}

/**
 * The shared vectors of the HashCover reference implementation, unchanged: src/test/data/
 * pq_script_assets.json of bitcoin-hashcover/bitcoin at 81b42da2ec52a6f0a7514cc5867e3a6d68ec232b
 * (branch p2mr-checkshrincs; sha256 c7c06f3b206dbc9cdab6c88ba3c9620e5bbba920b13ec8301441d441b4467642).
 *
 * Every entry runs as in the reference implementation: a valid spend stays valid under every
 * subset of its flags (each rule is a soft fork); an invalid one fails under every superset, with
 * the listed error under its own flags and with only the deployments it requires. The reference's
 * P2MR flag is P2MR with SCRIPT_VERIFY_P2MR_TAPSCRIPT here (its leaves of version 0xc0 as tapscript).
 *
 * The three entries that spend a P2MR leaf of version 0xc2 succeed in the reference, where 0xc2 is
 * undefined, and fail here, where it is the PQC leaf version: they are checked as such.
 */
BOOST_AUTO_TEST_CASE(hashcover_script_assets)
{
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    const auto combinations{VariedCombinations()};
    UniValue tests{read_json(json_tests::hashcover_script_assets)};
    BOOST_REQUIRE_EQUAL(tests.size(), 86U);
    // Entries requiring P521 from rbitcoin-org/bitcoin 823292296d5f9aa67df697d483589313d7bb5458,
    // src/test/data/pq_script_assets.json. This includes five P2MR spends.
    const UniValue p521{read_json(json_tests::p521_tapscript_vectors)};
    BOOST_REQUIRE_EQUAL(p521.size(), 49U);
    tests.push_backV(p521.getValues());
    unsigned checkshrincs{0}, p2mr{0}, leaf_0xc2{0}, valid{0};
    for (const UniValue& test : tests.getValues()) {
        const std::string comment{test["comment"].get_str()};
        script_verify_flags required{SCRIPT_VERIFY_NONE};
        for (const UniValue& name : test["requires"].getValues()) required |= ParseReferenceFlags(name.get_str());
        if (comment.starts_with("p2mr/")) {
            BOOST_CHECK_MESSAGE(required & SCRIPT_VERIFY_P2MR, comment);
            ++p2mr;
        } else if (comment.starts_with("p521/")) {
            BOOST_CHECK(required == SCRIPT_VERIFY_P521);
        } else {
            BOOST_CHECK_MESSAGE(comment.starts_with("checkshrincs/"), comment);
            BOOST_CHECK(required == SCRIPT_VERIFY_CHECKSHRINCS);
            ++checkshrincs;
        }

        CMutableTransaction mtx;
        SpanReader{ParseHex(test["tx"].get_str())} >> TX_NO_WITNESS(mtx);
        std::vector<CTxOut> prevouts;
        for (const UniValue& p : test["prevouts"].getValues()) {
            CTxOut txout;
            SpanReader{ParseHex(p.get_str())} >> txout;
            prevouts.push_back(txout);
        }
        BOOST_REQUIRE_EQUAL(prevouts.size(), mtx.vin.size());
        const size_t idx{static_cast<size_t>(test["index"].getInt<int64_t>())};
        const script_verify_flags test_flags{ParseReferenceFlags(test["flags"].get_str())};
        const bool success{test.exists("success")};
        const UniValue& spend{success ? test["success"] : test["failure"]};
        ScriptError err;

        if (IsLeafVersion0xc2Entry(comment)) {
            // Valid in the reference; here the leaf runs under the PQC leaf version's rules and
            // fails, with or without HashCover. Without P2MR, witness v2 is anyone-can-spend.
            BOOST_CHECK_MESSAGE(success, comment);
            ++leaf_0xc2;
            BOOST_CHECK_MESSAGE(!Verify(spend, mtx, prevouts, idx, test_flags, cache, err), comment);
            BOOST_CHECK_MESSAGE(!Verify(spend, mtx, prevouts, idx, test_flags & ~SCRIPT_VERIFY_P2MR_TAPSCRIPT, cache, err), comment);
            BOOST_CHECK_MESSAGE(Verify(spend, mtx, prevouts, idx, test_flags & ~REFERENCE_P2MR, cache, err), comment);
            continue;
        }
        if (success) ++valid;

        const bool own{Verify(spend, mtx, prevouts, idx, test_flags, cache, err)};
        BOOST_CHECK_MESSAGE(own == success, comment + ": " + ScriptErrorString(err));
        if (!success) {
            BOOST_CHECK_MESSAGE(ScriptErrorString(err).find(test["error"].get_str()) != std::string::npos,
                                comment + ": " + ScriptErrorString(err));
            const script_verify_flags deployments{REFERENCE_P2MR | SCRIPT_VERIFY_CHECKSHRINCS | SCRIPT_VERIFY_P521};
            BOOST_CHECK_MESSAGE(!Verify(spend, mtx, prevouts, idx, test_flags & ~(deployments & ~required), cache, err), comment + " (only required deployments)");
            BOOST_CHECK_MESSAGE(ScriptErrorString(err).find(test["error"].get_str()) != std::string::npos,
                                comment + " (only required deployments): " + ScriptErrorString(err));
        }
        for (const script_verify_flags varied : combinations) {
            const script_verify_flags flags{(test_flags & ~VARIED) | varied};
            if (success && (flags & test_flags) == flags) {
                BOOST_CHECK_MESSAGE(Verify(spend, mtx, prevouts, idx, flags, cache, err), comment + " (subset of flags)");
            }
            if (!success && (flags & test_flags) == test_flags) {
                BOOST_CHECK_MESSAGE(!Verify(spend, mtx, prevouts, idx, flags, cache, err), comment + " (superset of flags)");
            }
        }
        // Without HashCover the opcodes are OP_SUCCESSx: every spend of a P2TR leaf that contains one is valid.
        if (!success && comment.starts_with("checkshrincs/") && test["error"].get_str() != "Push value size limit exceeded") {
            BOOST_CHECK_MESSAGE(Verify(spend, mtx, prevouts, idx, test_flags & ~SCRIPT_VERIFY_CHECKSHRINCS, cache, err),
                                comment + " (OP_SUCCESSx without HashCover): " + ScriptErrorString(err));
        }
        // Without HashCover, a P2MR leaf of version 0xc0 is of an unknown version: every spend through one is valid.
        if (!success && comment.starts_with("p2mr/") && (test_flags & SCRIPT_VERIFY_P2MR_TAPSCRIPT) && test["error"].get_str().find("control") == std::string::npos &&
            test["error"].get_str() != "Witness program hash mismatch") {
            BOOST_CHECK_MESSAGE(Verify(spend, mtx, prevouts, idx, test_flags & ~(SCRIPT_VERIFY_P2MR_TAPSCRIPT | SCRIPT_VERIFY_CHECKSHRINCS), cache, err),
                                comment + " (unknown leaf version without HashCover): " + ScriptErrorString(err));
        }
    }
    BOOST_CHECK_EQUAL(checkshrincs, 60U);
    BOOST_CHECK_EQUAL(p2mr, 31U);
    BOOST_CHECK_EQUAL(leaf_0xc2, 3U);
    BOOST_CHECK_GT(valid, 0U);
}

/** The large element rules are those of BIP 342 tapscript: the PQC leaf version of P2MR, whose
 *  elements may be up to MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE bytes, may still copy them. */
BOOST_AUTO_TEST_CASE(large_elements_only_in_tapscript)
{
    const std::vector<unsigned char> large(600, 0x07);
    const BaseSignatureChecker checker;
    const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                    SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_CHECKSHRINCS};
    for (const CScript& script : {CScript{} << OP_DUP << OP_EQUAL,
                                  CScript{} << OP_1 << OP_PICK << OP_2DROP,
                                  CScript{} << OP_IFDUP << OP_2DROP << OP_1}) {
        for (const SigVersion sigversion : {SigVersion::TAPSCRIPT, SigVersion::P2MR_PQC}) {
            std::vector<std::vector<unsigned char>> stack{large};
            if (script[0] == OP_1) stack.push_back({0x01});
            ScriptExecutionData execdata;
            ScriptError err;
            const bool ok{EvalScript(stack, script, flags, checker, sigversion, execdata, &err)};
            if (sigversion == SigVersion::TAPSCRIPT) {
                BOOST_CHECK(!ok);
                BOOST_CHECK_EQUAL(err, SCRIPT_ERR_LARGE_ELEMENT);
            } else {
                BOOST_CHECK_MESSAGE(ok, ScriptErrorString(err));
            }
        }
    }
}

/** OP_CHECKSHRINCS* are BIP 342 tapscript opcodes: in the leaf versions of P2MR and in other
 *  scripts they are what they were. */
BOOST_AUTO_TEST_CASE(opcodes_only_in_tapscript)
{
    const BaseSignatureChecker checker;
    const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CHECKSHRINCS};
    for (const opcodetype op : {OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD}) {
        for (const SigVersion sigversion : {SigVersion::BASE, SigVersion::WITNESS_V0, SigVersion::P2MR_PQC, SigVersion::P2MR_ECC}) {
            std::vector<std::vector<unsigned char>> stack{{0x01}, {0x01}, {0x01}};
            ScriptExecutionData execdata;
            ScriptError err;
            BOOST_CHECK(!EvalScript(stack, CScript{} << op, flags, checker, sigversion, execdata, &err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
        }
    }
    BOOST_CHECK_EQUAL(GetOpName(OP_CHECKSHRINCS), "OP_CHECKSHRINCS");
    BOOST_CHECK_EQUAL(GetOpName(OP_CHECKSHRINCSVERIFY), "OP_CHECKSHRINCSVERIFY");
    BOOST_CHECK_EQUAL(GetOpName(OP_CHECKSHRINCSADD), "OP_CHECKSHRINCSADD");
}

namespace {
/** Spend a P2MR (witness v2) output of one leaf under the Merkle path branch. */
ScriptError SpendP2MR(const CScript& leaf_script, uint8_t leaf_version, std::vector<std::vector<unsigned char>> stack,
                      std::span<const unsigned char> branch, script_verify_flags flags, uint8_t control_byte_xor = 0)
{
    uint256 k{ComputeTapleafHash(leaf_version, leaf_script)};
    for (size_t pos = 0; pos < branch.size(); pos += 32) k = ComputeTapbranchHash(k, branch.subspan(pos, 32));
    const CScript spk{CScript{} << OP_2 << ToByteVector(k)};
    std::vector<unsigned char> control{static_cast<unsigned char>((leaf_version | 1) ^ control_byte_xor)};
    control.insert(control.end(), branch.begin(), branch.end());
    stack.emplace_back(leaf_script.begin(), leaf_script.end());
    stack.push_back(control);
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vout.resize(1);
    mtx.vin[0].scriptWitness.stack = stack;
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut{1000, spk}});
    ScriptError err;
    VerifyScript(CScript{}, spk, &tx.vin[0].scriptWitness, flags, TransactionSignatureChecker{&tx, 0, 1000, txdata, MissingDataBehavior::FAIL}, &err);
    return err;
}
} // namespace

/** With HashCover, P2MR leaves of version 0xc0 run as BIP 342 tapscript at every depth (BIP 360
 *  0.13.0). The leaf versions 0xc2 and 0xc4 keep their rules, trees of one leaf of those versions
 *  included. */
BOOST_AUTO_TEST_CASE(p2mr_tapscript_leaves)
{
    const script_verify_flags base{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
    const script_verify_flags on{base | SCRIPT_VERIFY_CHECKSHRINCS | SCRIPT_VERIFY_P2MR_TAPSCRIPT};
    const std::vector<unsigned char> sibling(32, 0x11);
    const std::span<const unsigned char> depth0{};
    const CScript fails{CScript{} << OP_FALSE};
    const CScript passes{CScript{} << OP_TRUE};
    for (const std::span<const unsigned char> branch : {depth0, std::span<const unsigned char>{sibling}}) {
        // Leaves of version 0xc0: tapscript with HashCover, anyone-can-spend without.
        BOOST_CHECK_EQUAL(SpendP2MR(fails, TAPROOT_LEAF_TAPSCRIPT, {}, branch, on), SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK_EQUAL(SpendP2MR(passes, TAPROOT_LEAF_TAPSCRIPT, {}, branch, on), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(SpendP2MR(fails, TAPROOT_LEAF_TAPSCRIPT, {}, branch, base), SCRIPT_ERR_OK);
        // An unknown leaf version still succeeds.
        BOOST_CHECK_EQUAL(SpendP2MR(fails, 0xc6, {}, branch, on), SCRIPT_ERR_OK);
    }
    // The PQC and ECC leaf versions run under their own rules at depth one and more, and a tree of
    // one leaf of those versions is still anyone-can-spend, with or without HashCover.
    for (const uint8_t version : {P2MR_LEAF_PQC, P2MR_LEAF_ECC}) {
        BOOST_CHECK_EQUAL(SpendP2MR(fails, version, {}, sibling, on), SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK_EQUAL(SpendP2MR(fails, version, {}, depth0, on), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(SpendP2MR(fails, version, {}, depth0, base), SCRIPT_ERR_OK);
    }
    // Policy: before HashCover, leaves of version 0xc0 are of an unknown version (and a tree of one
    // leaf is reserved); with it, they are standard tapscript.
    const script_verify_flags discourage{SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION};
    BOOST_CHECK_EQUAL(SpendP2MR(passes, TAPROOT_LEAF_TAPSCRIPT, {}, sibling, base | discourage), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
    BOOST_CHECK_EQUAL(SpendP2MR(passes, TAPROOT_LEAF_TAPSCRIPT, {}, depth0, base | discourage), SCRIPT_ERR_DISCOURAGE_P2MR_DEPTH_ZERO);
    BOOST_CHECK_EQUAL(SpendP2MR(passes, TAPROOT_LEAF_TAPSCRIPT, {}, sibling, on | discourage), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(SpendP2MR(passes, TAPROOT_LEAF_TAPSCRIPT, {}, depth0, on | discourage), SCRIPT_ERR_OK);
    // The lowest bit of the control byte must still be set.
    BOOST_CHECK_EQUAL(SpendP2MR(passes, TAPROOT_LEAF_TAPSCRIPT, {}, sibling, on, /*control_byte_xor=*/1), SCRIPT_ERR_P2MR_CONTROL_BIT);
    // Tapscript's element rules in 0xc0; the PQC leaf version keeps its 6000-byte elements, which it may copy.
    const std::vector<unsigned char> large(600, 0x07);
    BOOST_CHECK_EQUAL(SpendP2MR(CScript{} << OP_DROP << OP_TRUE, TAPROOT_LEAF_TAPSCRIPT, {large}, sibling, on), SCRIPT_ERR_PUSH_SIZE);
    const CScript copy{CScript{} << OP_DUP << OP_EQUAL << OP_0 << OP_IF << OP_CHECKSHRINCS << OP_ENDIF};
    BOOST_CHECK_EQUAL(SpendP2MR(copy, TAPROOT_LEAF_TAPSCRIPT, {large}, sibling, on), SCRIPT_ERR_LARGE_ELEMENT);
    BOOST_CHECK_EQUAL(SpendP2MR(CScript{} << OP_DUP << OP_EQUAL, P2MR_LEAF_PQC, {large}, sibling, on), SCRIPT_ERR_OK);
}

/** Default activation heights for the SHRINCSnet signet challenge and their overrides. */
/** The dummy checker stands in for every signature of a script, so that a size can be estimated
 *  without keys: a non-empty element passes a P-521 check as it passes the other two. */
BOOST_AUTO_TEST_CASE(dummy_checker_accepts_p521_signatures)
{
    const XOnlyPubKey internal{"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"_hex_u8};
    const CScript leaf{CScript{} << std::vector<unsigned char>(P521_TAPSCRIPT_PUBKEY_SIZE, 0x01) << OP_CHECKSIG};
    TaprootBuilder builder;
    builder.Add(0, leaf, TAPROOT_LEAF_TAPSCRIPT).Finalize(internal);
    const std::vector<unsigned char> leaf_bytes{leaf.begin(), leaf.end()};
    const auto controls{builder.GetSpendData().scripts.at({leaf_bytes, TAPROOT_LEAF_TAPSCRIPT})};
    const CScript script_pubkey{GetScriptForDestination(builder.GetOutput())};
    const script_verify_flags flags{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P521};

    CScriptWitness witness;
    witness.stack = {std::vector<unsigned char>(P521_TAPSCRIPT_SIGNATURE_SIZE, 0x00), leaf_bytes, *controls.begin()};
    ScriptError err;
    BOOST_CHECK_MESSAGE(VerifyScript(CScript{}, script_pubkey, &witness, flags, DUMMY_CHECKER, &err), ScriptErrorString(err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // An empty element is a failed check, as for the other signature types.
    witness.stack[0].clear();
    BOOST_CHECK(!VerifyScript(CScript{}, script_pubkey, &witness, flags, DUMMY_CHECKER, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(activation_height)
{
    constexpr int NEVER{std::numeric_limits<int>::max()};
    BOOST_CHECK_EQUAL(SHRINCSNET_HASHCOVER_HEIGHT, 1850);
    BOOST_CHECK_EQUAL(HexStr(SHRINCSNET_SIGNET_CHALLENGE), "512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae");

    CChainParams::SigNetOptions shrincsnet;
    shrincsnet.challenge = SHRINCSNET_SIGNET_CHALLENGE;
    const auto params{CChainParams::SigNet(shrincsnet)};
    BOOST_CHECK_EQUAL(params->GetConsensus().HashCoverHeight, 1850);
    BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_HASHCOVER), 1850);
    BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P521), 6990);

    // Each deployment can be overridden independently.
    shrincsnet.dep_opts.activation_heights[Consensus::DEPLOYMENT_HASHCOVER] = 2000;
    shrincsnet.dep_opts.activation_heights[Consensus::DEPLOYMENT_P521] = 2100;
    BOOST_CHECK_EQUAL(CChainParams::SigNet(shrincsnet)->GetConsensus().P521Height, 2100);
    BOOST_CHECK_EQUAL(CChainParams::SigNet(shrincsnet)->GetConsensus().HashCoverHeight, 2000);

    CChainParams::SigNetOptions other;
    other.challenge = std::vector<uint8_t>{OP_TRUE};
    BOOST_CHECK_EQUAL(CChainParams::SigNet(other)->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::SigNet(other)->GetConsensus().P521Height, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::SigNet()->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::SigNet()->GetConsensus().P521Height, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::Main()->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::Main()->GetConsensus().P521Height, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::RegTest(CChainParams::RegTestOptions{})->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::RegTest(CChainParams::RegTestOptions{})->GetConsensus().P521Height, NEVER);
}

BOOST_AUTO_TEST_SUITE_END()
