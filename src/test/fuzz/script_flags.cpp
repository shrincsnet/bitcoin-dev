// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <test/util/script.h>

#include <cassert>
#include <ios>
#include <utility>
#include <vector>

static SpanReader& operator>>(SpanReader& ds, script_verify_flags& f)
{
    script_verify_flags::value_type n{0};
    ds >> n;
    f = script_verify_flags::from_int(n);
    assert(n == f.as_int());
    return ds;
}

/** The fuzzed flags without the deployment flags that are not soft forks next to
 *  the policy flag that discourages what they define (see interpreter.h): while
 *  that policy flag is set both before and after the toggle, adding such a
 *  deployment flag can turn a failure into a pass, and removing it a pass into a
 *  failure. */
static script_verify_flags WithoutPolicyGatedDeployments(bool ret, script_verify_flags verify_flags, script_verify_flags fuzzed_flags)
{
    static constexpr std::pair<script_verify_flag_name, script_verify_flag_name> GATED[]{
        {SCRIPT_VERIFY_P2MR, SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM},
        {SCRIPT_VERIFY_P2MR_TAPSCRIPT, SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION},
        {SCRIPT_VERIFY_CHECKSHRINCS, SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS},
    };
    const script_verify_flags toggled_flags{ret ? (verify_flags & ~fuzzed_flags) : (verify_flags | fuzzed_flags)};
    for (const auto& [deployment, discourage] : GATED) {
        if (verify_flags & toggled_flags & discourage) fuzzed_flags = fuzzed_flags & ~script_verify_flags{deployment};
    }
    return fuzzed_flags;
}

FUZZ_TARGET(script_flags)
{
    if (buffer.size() > 100'000) return;
    SpanReader ds{buffer};
    try {
        const CTransaction tx(deserialize, TX_WITH_WITNESS, ds);

        script_verify_flags verify_flags;
        ds >> verify_flags;

        assert(verify_flags == script_verify_flags::from_int(verify_flags.as_int()));

        if (!IsValidFlagCombination(verify_flags)) return;

        script_verify_flags fuzzed_flags;
        ds >> fuzzed_flags;

        std::vector<CTxOut> spent_outputs;
        for (unsigned i = 0; i < tx.vin.size(); ++i) {
            CTxOut prevout;
            ds >> prevout;
            if (!MoneyRange(prevout.nValue)) {
                // prevouts should be consensus-valid
                prevout.nValue = 1;
            }
            spent_outputs.push_back(prevout);
        }
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::move(spent_outputs));

        for (unsigned i = 0; i < tx.vin.size(); ++i) {
            const CTxOut& prevout = txdata.m_spent_outputs.at(i);
            const TransactionSignatureChecker checker{&tx, i, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};

            ScriptError serror;
            const bool ret = VerifyScript(tx.vin.at(i).scriptSig, prevout.scriptPubKey, &tx.vin.at(i).scriptWitness, verify_flags, checker, &serror);
            assert(ret == (serror == SCRIPT_ERR_OK));

            // Verify that removing flags from a passing test or adding flags to a failing test does not change the result
            const script_verify_flags toggled_flags{WithoutPolicyGatedDeployments(ret, verify_flags, fuzzed_flags)};
            if (ret) {
                verify_flags &= ~toggled_flags;
            } else {
                verify_flags |= toggled_flags;
            }
            if (!IsValidFlagCombination(verify_flags)) return;

            ScriptError serror_fuzzed;
            const bool ret_fuzzed = VerifyScript(tx.vin.at(i).scriptSig, prevout.scriptPubKey, &tx.vin.at(i).scriptWitness, verify_flags, checker, &serror_fuzzed);
            assert(ret_fuzzed == (serror_fuzzed == SCRIPT_ERR_OK));

            assert(ret_fuzzed == ret);
        }
    } catch (const std::ios_base::failure&) {
        return;
    }
}
