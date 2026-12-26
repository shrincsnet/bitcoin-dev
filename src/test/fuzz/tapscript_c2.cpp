// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <script/interpreter.h>
#include <script/p521.h>
#include <script/script.h>
#include <script/script_error.h>
#include <serialize.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

// Fuzz targets for script leaf version 0xc2 (bip-tapscript-c2): the two signature verifiers it
// adds, on arbitrary keys and signatures, and its stack of shared items against a stack of vectors.

using valtype = std::vector<unsigned char>;

namespace {

constexpr script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                    SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_C2};

/** A signature of any key type is valid if its first byte is odd. */
class OddSignatureChecker : public BaseSignatureChecker
{
    static bool Check(std::span<const unsigned char> sig, ScriptError* serror)
    {
        if (sig[0] & 1) return true;
        if (serror) *serror = SCRIPT_ERR_SCHNORR_SIG;
        return false;
    }

public:
    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override { return Check(sig, serror); }
    bool CheckShrincsSignature(std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override { return Check(sig, serror); }
    bool CheckP521Signature(std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override { return Check(sig, serror); }
};

CScriptWitness MakeWitness(std::vector<valtype> stack, const CScript& script)
{
    stack.emplace_back(script.begin(), script.end());
    stack.push_back({TAPROOT_LEAF_TAPSCRIPT_C2 | 1});
    return CScriptWitness{std::move(stack)};
}

/** Spend a P2MR output whose only leaf is script: VerifyScript runs it on a stack of shared items. */
ScriptError Spend(const std::vector<valtype>& stack, const CScript& script)
{
    const valtype control{TAPROOT_LEAF_TAPSCRIPT_C2 | 1};
    const uint256 root{ComputeP2MRMerkleRoot(control, ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT_C2, script))};
    const CScript script_pubkey{CScript() << OP_2 << ToByteVector(root)};
    const CScriptWitness witness{MakeWitness(stack, script)};
    ScriptError err;
    const bool ret{VerifyScript(CScript(), script_pubkey, &witness, FLAGS, OddSignatureChecker(), &err)};
    assert(ret == (err == SCRIPT_ERR_OK));
    return err;
}

/** Whether an item is true: neither empty, nor zeros, nor zeros and then 0x80 (negative zero). */
bool IsTrue(valtype item)
{
    if (!item.empty() && item.back() == 0x80) item.back() = 0;
    return std::ranges::any_of(item, [](unsigned char c) { return c != 0; });
}

valtype Sha256(const valtype& data)
{
    valtype hash(CSHA256::OUTPUT_SIZE);
    CSHA256().Write(data.data(), data.size()).Finalize(hash.data());
    return hash;
}

} // namespace

FUZZ_TARGET(shrincs_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    // Mostly keys and contexts of a valid size, so that the signature is what is explored.
    const valtype pubkey{provider.ConsumeBytes<unsigned char>(provider.ConsumeBool() ? shrincs::PUBKEY_SIZE : provider.ConsumeIntegralInRange<size_t>(0, 2 * shrincs::PUBKEY_SIZE))};
    const valtype ctx{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, shrincs::CONTEXT_SIZE_MAX + 1))};
    const valtype message{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
    const valtype sig{provider.ConsumeRemainingBytes<unsigned char>()};

    const bool valid{shrincs::Verify(message, sig, ctx, pubkey)};
    if (valid) {
        // A valid signature has a valid key and context, and the one size its indicator byte allows.
        assert(pubkey.size() == shrincs::PUBKEY_SIZE);
        assert(ctx.size() <= shrincs::CONTEXT_SIZE_MAX);
        assert(!sig.empty() && sig.size() == shrincs::SignatureSize(sig[0]));
        valtype longer_sig{sig};
        longer_sig.push_back(0);
        assert(!shrincs::Verify(message, longer_sig, ctx, pubkey));

        // It commits to the message, to the context and to where one ends and the other begins.
        valtype other_message{message};
        other_message.push_back(0);
        assert(!shrincs::Verify(other_message, sig, ctx, pubkey));
        valtype other_ctx{ctx};
        if (ctx.size() < shrincs::CONTEXT_SIZE_MAX) {
            other_ctx.push_back(0);
            assert(!shrincs::Verify(message, sig, other_ctx, pubkey));
            other_ctx.pop_back();
        }
        if (!ctx.empty()) {
            other_message = message;
            other_message.insert(other_message.begin(), ctx.back());
            other_ctx.pop_back();
            assert(!shrincs::Verify(other_message, sig, other_ctx, pubkey));
        }
    }
    if (!sig.empty()) {
        const size_t size{shrincs::SignatureSize(sig[0])};
        assert(size >= shrincs::STATEFUL_SIGNATURE_SIZE_MIN && size <= shrincs::SIGNATURE_SIZE_MAX);
        assert((size == shrincs::STATELESS_SIGNATURE_SIZE) == (sig[0] == SHRINCS_STATELESS_INDICATOR));
        // Deeper leaves have longer authentication paths.
        if (sig[0] > 0 && sig[0] != SHRINCS_STATELESS_INDICATOR) assert(size < shrincs::SignatureSize(sig[0] - 1));
    }
    // Verification is deterministic.
    assert(shrincs::Verify(message, sig, ctx, pubkey) == valid);
}

FUZZ_TARGET(p521_verify)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const valtype pubkey{provider.ConsumeBytes<unsigned char>(provider.ConsumeBool() ? P521_PUBKEY_SIZE : provider.ConsumeIntegralInRange<size_t>(0, 2 * P521_PUBKEY_SIZE))};
    valtype msg{provider.ConsumeBytes<unsigned char>(uint256::size())};
    msg.resize(uint256::size());
    const valtype sig{provider.ConsumeRemainingBytes<unsigned char>()};

    const bool valid{P521Verify(sig, pubkey, uint256{msg})};
    if (valid) {
        assert(pubkey.size() == P521_PUBKEY_SIZE);
        assert(sig.size() == P521_SIGNATURE_SIZE);
    }
    assert(P521Verify(sig, pubkey, uint256{msg}) == valid);
}

FUZZ_TARGET(tapscript_c2_shared_stack)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    // Few initial items, so that the limit on their number does not apply, of the sizes that matter:
    // around the size above which an item keeps its hashes, and up to the largest.
    std::vector<valtype> stack(provider.ConsumeIntegralInRange<size_t>(0, 12));
    for (valtype& item : stack) {
        const size_t size{provider.PickValueInArray<size_t>({0, 1, 2, 32, 48, 66, MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_ELEMENT_SIZE + 1, 549, 5778, MAX_TAPSCRIPT_C2_ELEMENT_SIZE})};
        item.assign(size, provider.ConsumeIntegral<uint8_t>());
        if (!item.empty()) item[provider.ConsumeBool() ? 0 : size - 1] = provider.ConsumeIntegral<uint8_t>();
    }
    const valtype script_bytes{provider.ConsumeRemainingBytes<unsigned char>()};
    const CScript script{script_bytes.begin(), script_bytes.end()};

    // An OP_SUCCESSx makes the spend valid before the script runs; EvalScript does not know that.
    {
        CScript::const_iterator pc{script.begin()};
        opcodetype opcode;
        while (pc < script.end()) {
            if (!script.GetOp(pc, opcode)) {
                assert(Spend(stack, script) == SCRIPT_ERR_BAD_OPCODE);
                return;
            }
            if (IsOpSuccess(opcode)) {
                assert(Spend(stack, script) == SCRIPT_ERR_OK);
                return;
            }
        }
    }

    // The reference: the same script on a stack of vectors, with the same budget.
    std::vector<valtype> result{stack};
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left = ::GetSerializeSize(MakeWitness(stack, script)) + VALIDATION_WEIGHT_OFFSET;
    execdata.m_validation_weight_left_init = true;
    ScriptError expected;
    const bool ret{EvalScript(result, script, FLAGS, OddSignatureChecker(), SigVersion::TAPSCRIPT_C2, execdata, &expected)};
    assert(ret == (expected == SCRIPT_ERR_OK));

    if (expected != SCRIPT_ERR_OK) {
        assert(Spend(stack, script) == expected);
        return;
    }
    const ScriptError final_stack{result.size() != 1 ? SCRIPT_ERR_CLEANSTACK :
                                  IsTrue(result[0]) ? SCRIPT_ERR_OK : SCRIPT_ERR_EVAL_FALSE};
    assert(Spend(stack, script) == final_stack);

    // The items that the script leaves are the same ones, by size and hash.
    if (result.size() > 100) return;
    CScript check{script};
    for (auto it = result.rbegin(); it != result.rend(); ++it) {
        check << OP_SIZE << int64_t(it->size()) << OP_EQUALVERIFY << OP_SHA256 << Sha256(*it) << OP_EQUALVERIFY;
    }
    check << OP_1;
    assert(Spend(stack, check) == SCRIPT_ERR_OK);
}
