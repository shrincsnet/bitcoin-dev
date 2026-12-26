// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/p2mr.h>

#include <crypto/shrincs.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/verify_flags.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace {

/**
 * Answers every check with the next bit of a fixed number, as no fuzzer can make
 * a valid signature. Checkers with the same number give the same answers, so that
 * runs of one spend under different flags can be compared.
 */
class PatternSignatureChecker : public BaseSignatureChecker
{
    const uint64_t m_answers;
    mutable unsigned m_calls{0};

    bool Next() const { return (m_answers >> (m_calls++ % 64)) & 1; }

public:
    explicit PatternSignatureChecker(uint64_t answers) : m_answers{answers} {}

    bool CheckSchnorrSignature(std::span<const unsigned char>, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError*) const override { return Next(); }
    bool CheckP2MRSignature(std::span<const unsigned char>, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError*) const override { return Next(); }
    bool CheckShrincsSignature(std::span<const unsigned char>, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError*) const override { return Next(); }
    bool CheckLockTime(const CScriptNum&) const override { return Next(); }
    bool CheckSequence(const CScriptNum&) const override { return Next(); }
};

/** Bytes of the input, or a repeated byte: large elements need no large input. */
std::vector<unsigned char> ConsumeElement(FuzzedDataProvider& provider)
{
    if (provider.ConsumeBool()) return ConsumeRandomLengthByteVector(provider, /*max_length=*/200);
    const auto size{provider.ConsumeIntegralInRange<size_t>(0, MAX_P2MR_PQC_SCRIPT_ELEMENT_SIZE + 1)};
    return std::vector<unsigned char>(size, provider.ConsumeIntegral<uint8_t>());
}

/** A script with, among anything else, public keys of the sizes that the leaf versions know. */
CScript ConsumeLeafScript(FuzzedDataProvider& provider)
{
    CScript script;
    LIMITED_WHILE (provider.ConsumeBool(), 20) {
        CallOneOf(
            provider,
            [&] {
                const auto size{provider.PickValueInArray({
                    P2MR_PQC_KEY_SHRINCS_SIZE,
                    P2MR_PQC_KEY_HYBRID_SIZE,
                    P2MR_PQC_KEY_HYBRID_SECP256K1_SIZE,
                    P2MR_ECC_KEY_SIZE,
                    P2MR_ECC_KEY_HYBRID_SECP256K1_SIZE,
                    shrincs::PUBKEY_SIZE,
                    XOnlyPubKey::size(),
                })};
                std::vector<unsigned char> key(size, provider.ConsumeIntegral<uint8_t>());
                key[0] = provider.PickValueInArray({P2MR_PQC_KEY_SHRINCS, P2MR_PQC_KEY_HYBRID, P2MR_PQC_KEY_HYBRID_SECP256K1, key[1]});
                script << key;
            },
            [&] {
                script << provider.PickValueInArray({OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD});
            },
            [&] {
                const CScript part{ConsumeScript(provider)};
                script.insert(script.end(), part.begin(), part.end());
            });
    }
    return script;
}

} // namespace

FUZZ_TARGET(p2mr_leaf)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    const auto flags{script_verify_flags::from_int(provider.ConsumeIntegral<script_verify_flags::value_type>()) |
                     SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR};
    const auto answers{provider.ConsumeIntegral<uint64_t>()};

    const uint8_t leaf_version = provider.ConsumeBool() ?
                                     provider.PickValueInArray({TAPROOT_LEAF_TAPSCRIPT, P2MR_LEAF_PQC, P2MR_LEAF_ECC}) :
                                     provider.ConsumeIntegral<uint8_t>() & TAPROOT_LEAF_MASK;
    // The lowest bit of the control byte must be set.
    const bool control_bit{provider.ConsumeIntegralInRange<uint8_t>(0, 15) != 0};
    std::vector<unsigned char> control{static_cast<unsigned char>(leaf_version | control_bit)};
    const size_t path_length{provider.ConsumeIntegralInRange<size_t>(0, 4)};
    const auto path{ConsumeFixedLengthByteVector(provider, path_length * TAPROOT_CONTROL_NODE_SIZE)};
    control.insert(control.end(), path.begin(), path.end());

    CMutableTransaction mtx;
    mtx.vin.resize(1);
    auto& stack{mtx.vin[0].scriptWitness.stack};
    LIMITED_WHILE (provider.ConsumeBool(), 20) {
        stack.push_back(ConsumeElement(provider));
    }
    const bool annex{provider.ConsumeBool()};
    const CScript script{ConsumeLeafScript(provider)};
    stack.emplace_back(script.begin(), script.end());
    stack.push_back(control);
    if (annex) stack.push_back({ANNEX_TAG});
    const CTransaction tx{mtx};

    // The output commits to the script, so that the spend always gets to the leaf.
    const uint256 root{ComputeP2MRMerkleRoot(control, ComputeTapleafHash(leaf_version, script))};
    const CScript script_pubkey{CScript{} << OP_2 << std::vector<unsigned char>{root.begin(), root.end()}};

    const auto verify{[&](script_verify_flags with_flags) {
        ScriptError error;
        const bool ret{VerifyScript(CScript{}, script_pubkey, &tx.vin[0].scriptWitness, with_flags, PatternSignatureChecker{answers}, &error)};
        assert(ret == (error == SCRIPT_ERR_OK));
        return std::pair{ret, error};
    }};

    const auto enabled{verify(flags & ~SCRIPT_VERIFY_P2MR_ECC_DISABLED)};
    const auto disabled{verify(flags | SCRIPT_VERIFY_P2MR_ECC_DISABLED)};
    // Without that bit, the control block of leaf version 0x50 is taken for an annex when it comes last.
    if (!control_bit && (annex || leaf_version != ANNEX_TAG)) assert(enabled.second == SCRIPT_ERR_P2MR_CONTROL_BIT);

    // Tripping the Tripwire disables the ECC leaf version, and nothing else. A
    // tree of depth zero is not executed.
    if (control_bit && leaf_version == P2MR_LEAF_ECC && path_length > 0) {
        assert(disabled.second == SCRIPT_ERR_P2MR_ECC_DISABLED);
        // The mempool relies on this to find the spends to remove.
        assert(MaySpendP2MREccLeaf(tx));
    } else {
        assert(disabled == enabled);
    }

    // Running leaves of version 0xc0 as tapscript is a soft fork.
    const auto consensus_flags{flags & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION};
    if (verify(consensus_flags | SCRIPT_VERIFY_P2MR_TAPSCRIPT).first) {
        assert(verify(consensus_flags & ~SCRIPT_VERIFY_P2MR_TAPSCRIPT).first);
    }
}
