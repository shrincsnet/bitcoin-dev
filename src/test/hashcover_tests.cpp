// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <streams.h>
#include <test/data/hashcover_script_assets.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <limits>
#include <string>
#include <vector>

script_verify_flags ParseScriptFlags(std::string strFlags);

namespace {

/** Flags whose presence changes these spends. The others are always as the entry lists them. */
constexpr script_verify_flags VARIED{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                     SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_CHECKSHRINCS};

/** Every combination of the VARIED flags that a chain can have. */
std::vector<script_verify_flags> VariedCombinations()
{
    const script_verify_flags bits[]{SCRIPT_VERIFY_P2SH, SCRIPT_VERIFY_WITNESS, SCRIPT_VERIFY_TAPROOT,
                                     SCRIPT_VERIFY_P2MR, SCRIPT_VERIFY_CHECKSHRINCS};
    std::vector<script_verify_flags> ret;
    for (unsigned i = 0; i < (1u << std::size(bits)); ++i) {
        script_verify_flags f{SCRIPT_VERIFY_NONE};
        for (size_t b = 0; b < std::size(bits); ++b) {
            if (i & (1u << b)) f |= bits[b];
        }
        if ((f & SCRIPT_VERIFY_WITNESS) && !(f & SCRIPT_VERIFY_P2SH)) continue;
        if ((f & SCRIPT_VERIFY_TAPROOT) && !(f & SCRIPT_VERIFY_WITNESS)) continue;
        if ((f & SCRIPT_VERIFY_P2MR) && !(f & SCRIPT_VERIFY_WITNESS)) continue;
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

/**
 * The shared vectors of the HashCover reference implementation, unchanged: src/test/data/
 * pq_script_assets.json of bitcoin-hashcover/bitcoin at 81b42da2ec52a6f0a7514cc5867e3a6d68ec232b
 * (branch p2mr-checkshrincs; sha256 c7c06f3b206dbc9cdab6c88ba3c9620e5bbba920b13ec8301441d441b4467642).
 *
 * Every entry that requires only CHECKSHRINCS (bip-checkshrincs) runs, as in the reference
 * implementation: a valid spend stays valid under every subset of its flags (each rule is a soft
 * fork); an invalid one fails under every superset, with the listed error under its own flags and
 * with only the deployments it requires. These are spends of P2TR (witness v1) script paths.
 *
 * The entries that require P2MR are for BIP 360 as the reference implements it, where P2MR leaves
 * run BIP 342 tapscript (leaf version 0xc0). The P2MR of this branch defines leaf versions 0xc2 and
 * 0xc4 instead (doc/p2mr-pqc.md), and HashCover does not change it, so they are counted and skipped.
 */
BOOST_AUTO_TEST_CASE(hashcover_script_assets)
{
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    const auto combinations{VariedCombinations()};
    const UniValue tests{read_json(json_tests::hashcover_script_assets)};
    BOOST_REQUIRE_EQUAL(tests.size(), 86U);
    unsigned run{0}, skipped{0}, valid{0};
    for (const UniValue& test : tests.getValues()) {
        const std::string comment{test["comment"].get_str()};
        script_verify_flags required{SCRIPT_VERIFY_NONE};
        for (const UniValue& name : test["requires"].getValues()) required |= ParseScriptFlags(name.get_str());
        if (required & SCRIPT_VERIFY_P2MR) {
            BOOST_CHECK_MESSAGE(comment.starts_with("p2mr/"), comment);
            ++skipped;
            continue;
        }
        BOOST_CHECK_MESSAGE(comment.starts_with("checkshrincs/"), comment);
        BOOST_CHECK(required == SCRIPT_VERIFY_CHECKSHRINCS);
        ++run;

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
        // Every one of them spends a P2TR output.
        BOOST_CHECK_MESSAGE(prevouts[idx].scriptPubKey.size() == 34 && prevouts[idx].scriptPubKey[0] == OP_1, comment);
        const script_verify_flags test_flags{ParseScriptFlags(test["flags"].get_str())};
        const bool success{test.exists("success")};
        if (success) ++valid;
        const UniValue& spend{success ? test["success"] : test["failure"]};

        ScriptError err;
        const bool own{Verify(spend, mtx, prevouts, idx, test_flags, cache, err)};
        BOOST_CHECK_MESSAGE(own == success, comment + ": " + ScriptErrorString(err));
        if (!success) {
            BOOST_CHECK_MESSAGE(ScriptErrorString(err).find(test["error"].get_str()) != std::string::npos,
                                comment + ": " + ScriptErrorString(err));
            const script_verify_flags deployments{SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_CHECKSHRINCS};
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
        // Without HashCover the opcodes are OP_SUCCESSx: every spend whose script contains one is valid.
        if (!success && (test_flags & SCRIPT_VERIFY_CHECKSHRINCS) && test["error"].get_str() != "Push value size limit exceeded") {
            BOOST_CHECK_MESSAGE(Verify(spend, mtx, prevouts, idx, test_flags & ~SCRIPT_VERIFY_CHECKSHRINCS, cache, err),
                                comment + " (OP_SUCCESSx without HashCover): " + ScriptErrorString(err));
        }
    }
    BOOST_CHECK_EQUAL(run, 60U);
    BOOST_CHECK_EQUAL(skipped, 26U);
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

/** SHRINCSnet activates HashCover at height 1850. No other network does, unless told to. */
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

    // -testactivationheight still moves it, on SHRINCSnet as anywhere.
    shrincsnet.dep_opts.activation_heights[Consensus::DEPLOYMENT_HASHCOVER] = 2000;
    BOOST_CHECK_EQUAL(CChainParams::SigNet(shrincsnet)->GetConsensus().HashCoverHeight, 2000);

    CChainParams::SigNetOptions other;
    other.challenge = std::vector<uint8_t>{OP_TRUE};
    BOOST_CHECK_EQUAL(CChainParams::SigNet(other)->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::SigNet()->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::Main()->GetConsensus().HashCoverHeight, NEVER);
    BOOST_CHECK_EQUAL(CChainParams::RegTest(CChainParams::RegTestOptions{})->GetConsensus().HashCoverHeight, NEVER);
}

BOOST_AUTO_TEST_SUITE_END()
